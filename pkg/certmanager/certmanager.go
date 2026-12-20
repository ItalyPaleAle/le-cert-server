package certmanager

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
	"golang.org/x/sync/singleflight"

	"github.com/italypaleale/le-cert-server/pkg/config"
	"github.com/italypaleale/le-cert-server/pkg/metrics"
	"github.com/italypaleale/le-cert-server/pkg/storage"
)

var (
	// ErrRenewTooSoon is returned when a renewal is requested for a certificate that is not yet due for renewal
	// It guards the manual renewal endpoint against wasting Let's Encrypt rate limits on redundant requests
	ErrRenewTooSoon = errors.New("certificate not yet due for renewal")

	// ErrCertificateNotFound is returned when renewing or rekeying a domain that has no stored certificate
	ErrCertificateNotFound = errors.New("certificate not found")
)

// CertManager handles certificate acquisition and renewal
type CertManager interface {
	ObtainCertificate(ctx context.Context, domain string) (cert *storage.Certificate, cached bool, err error)
	RenewCertificate(ctx context.Context, domain string) (*storage.Certificate, error)
	RenewExpiringCertificates(ctx context.Context) error
	RekeyCertificate(ctx context.Context, domain string) (*storage.Certificate, error)
	RolloverAccountKey(ctx context.Context, opts RolloverAccountKeyOptions) (*AccountKeyRolloverResult, error)
}

// RolloverAccountKeyOptions contains options for RolloverAccountKey
type RolloverAccountKeyOptions struct {
	// Roll over the key even if the stored account key belongs to an account on a different ACME server than the configured one, such as production Let's Encrypt when staging is configured
	// The new key is then associated only to the account on the configured ACME server, so this is meant for copies of the database made for testing
	AllowOtherCA bool
}

// AccountKeyRolloverResult describes a completed ACME account key rollover
type AccountKeyRolloverResult struct {
	// URL of the ACME account, which is the same before and after the rollover
	AccountURL string
	// Type of the key that was replaced
	OldKeyType certcrypto.KeyType
	// Type of the new key
	NewKeyType certcrypto.KeyType
	// True when the ACME server had already applied the rollover in an earlier run that was interrupted, and this run only saved the new key
	Resumed bool
}

// certManager is the internal implementation of the CertManager interface
type certManager struct {
	storage    *storage.Storage
	appMetrics *metrics.AppMetrics

	// Collapses concurrent calls of the same operation (obtain, renew or rekey) for the same domain into a single ACME call
	// Without this, multiple nodes requesting the same uncached certificate at once would each start an independent ACME order, racing on the DNS-01 challenge record and exhausting Let's Encrypt rate limits
	group singleflight.Group

	// Runs different operations on the same domain one at a time
	// Each operation reads the stored certificate after acquiring the lock, so a renewal that waits for an obtain finds the new certificate instead of starting a second ACME order
	domainLocks domainLocks

	// ACME directory URL and HTTP client that override the Let's Encrypt directory chosen from the configuration and lego's default client
	// They are set in tests only
	caDirURL   string
	httpClient *http.Client
}

// obtainResult is the value shared between callers collapsed by the singleflight group
type obtainResult struct {
	cert   *storage.Certificate
	cached bool
}

// NewCertManager creates a new certificate manager
func NewCertManager(store *storage.Storage, appMetrics *metrics.AppMetrics) (CertManager, error) {
	// Hook up lego's logger
	setLegoLogger()

	return &certManager{
		storage:    store,
		appMetrics: appMetrics,
	}, nil
}

// User implements the lego registration.User interface
type User struct {
	Email        string
	Registration *acme.ExtendedAccount
	key          crypto.Signer

	// New account key of an account key rollover that hasn't finished, if any
	pendingKey crypto.Signer
}

func (u *User) GetEmail() string {
	return u.Email
}

func (u *User) GetRegistration() *acme.ExtendedAccount {
	return u.Registration
}

func (u *User) GetPrivateKey() crypto.Signer {
	return u.key
}

// PrivateKeyType returns the key type of a PEM-encoded private key, such as the one stored with a certificate
func PrivateKeyType(keyPEM []byte) (certcrypto.KeyType, error) {
	key, err := certcrypto.ParsePEMPrivateKey(keyPEM)
	if err != nil {
		return "", fmt.Errorf("failed to parse private key: %w", err)
	}

	kt, err := certcrypto.GetPrivateKeyType(key)
	if err != nil {
		return "", fmt.Errorf("failed to get private key type: %w", err)
	}

	return kt, nil
}

// parseAccountKey decodes an account key stored as PEM-encoded PKCS#8
func parseAccountKey(keyPEM []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	// Ensure the account key implements crypto.Signer
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("stored private key of type %T does not implement crypto.Signer", parsed)
	}

	return key, nil
}

// marshalAccountKey encodes an account key as PEM-encoded PKCS#8
func marshalAccountKey(key crypto.Signer) ([]byte, error) {
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyBytes,
	}), nil
}

// getOrCreateUser gets or creates a Let's Encrypt user
func (cm *certManager) getOrCreateUser(ctx context.Context) (*User, error) {
	cfg := config.Get()

	// Try to load existing credentials
	creds, err := cm.storage.GetLECredentials(ctx, cfg.LetsEncrypt.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to get Let's Encrypt credentials: %w", err)
	}

	if creds == nil {
		// Generate a new key, then load the stored one
		// If another request or process saved a key first, that one is used
		err = cm.createAccountKey(ctx, cfg.LetsEncrypt.Email)
		if err != nil {
			return nil, fmt.Errorf("failed to generate LE key: %w", err)
		}

		creds, err = cm.storage.GetLECredentials(ctx, cfg.LetsEncrypt.Email)
		if err != nil {
			return nil, fmt.Errorf("failed to get Let's Encrypt credentials: %w", err)
		}
		if creds == nil {
			return nil, errors.New("the new Let's Encrypt credentials were not found after saving them")
		}
	}

	privateKey, err := parseAccountKey(creds.Key)
	if err != nil {
		return nil, err
	}

	// An existing account keeps its key until the operator rolls it over, so remind them when it isn't P-384
	warnOutdatedAccountKey(ctx, privateKey)

	user := &User{
		Email: cfg.LetsEncrypt.Email,
		key:   privateKey,
	}

	if len(creds.PendingKey) > 0 {
		slog.WarnContext(ctx, "An ACME account key rollover did not finish - run the 'rollover-account-key' command again to complete it")

		user.pendingKey, err = parseAccountKey(creds.PendingKey)
		if err != nil {
			return nil, fmt.Errorf("failed to parse the account key of the unfinished rollover: %w", err)
		}
	}

	return user, nil
}

// warnOutdatedAccountKey logs a warning if the account key is not of the account key type
func warnOutdatedAccountKey(ctx context.Context, key crypto.Signer) {
	have, err := certcrypto.GetPrivateKeyType(key)
	if err != nil || have == accountKeyType {
		return
	}

	slog.WarnContext(ctx, "The ACME account key is not a P-384 key - run the 'rollover-account-key' command to replace it",
		slog.String("keyType", string(have)),
		slog.String("wantKeyType", string(accountKeyType)),
	)
}

// createAccountKey generates a new account key and saves it, unless an account key is already stored for the email
func (cm *certManager) createAccountKey(ctx context.Context, email string) error {
	// Generate new key
	privateKey, err := certcrypto.GeneratePrivateKey(accountKeyType)
	if err != nil {
		return fmt.Errorf("failed to generate private key: %w", err)
	}

	// Save the key using PKCS#8 format
	keyPEM, err := marshalAccountKey(privateKey)
	if err != nil {
		return err
	}

	newCreds := &storage.LECredentials{
		Email:        email,
		KeyType:      string(accountKeyType),
		Key:          keyPEM,
		DirectoryURL: cm.directoryURL(),
	}

	_, err = cm.storage.CreateLECredentials(ctx, newCreds)
	if err != nil {
		return fmt.Errorf("failed to save credentials: %w", err)
	}

	return nil
}

// directoryURL returns the URL of the ACME directory to use
func (cm *certManager) directoryURL() string {
	if cm.caDirURL != "" {
		return cm.caDirURL
	}

	// Use staging or production
	if config.Get().LetsEncrypt.Staging {
		return lego.DirectoryURLLetsEncryptStaging
	}

	return lego.DirectoryURLLetsEncrypt
}

// newACMEClient creates a lego ACME client for the user, without registering the account or configuring a challenge provider
func (cm *certManager) newACMEClient(user *User) (*lego.Client, error) {
	legoConfig := lego.NewConfig(user)
	legoConfig.CADirURL = cm.directoryURL()
	if cm.httpClient != nil {
		legoConfig.HTTPClient = cm.httpClient
	}

	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create lego client: %w", err)
	}

	return client, nil
}

// createLegoClient creates a lego ACME client that is registered and ready to request certificates
func (cm *certManager) createLegoClient(ctx context.Context, user *User) (*lego.Client, error) {
	client, err := cm.accountClient(ctx, user)
	if err != nil {
		return nil, err
	}

	// Configure DNS provider
	provider, err := cm.createDNSProvider()
	if err != nil {
		return nil, fmt.Errorf("failed to create DNS provider: %w", err)
	}

	err = client.Challenge.SetDNS01Provider(provider)
	if err != nil {
		return nil, fmt.Errorf("failed to set DNS provider: %w", err)
	}

	return client, nil
}

// accountClient creates a lego ACME client that signs requests for the user's ACME account, registering the account if needed
func (cm *certManager) accountClient(ctx context.Context, user *User) (*lego.Client, error) {
	// While an account key rollover hasn't finished, the ACME server may have already associated the account to the new key
	// Registering the stored key would then create a second account, so look up the account with either key instead
	if user.pendingKey != nil {
		return cm.unfinishedRolloverClient(ctx, user)
	}

	client, err := cm.newACMEClient(user)
	if err != nil {
		return nil, err
	}

	// Register if needed
	if user.Registration == nil {
		reg, err := client.Registration.Register(ctx, registration.RegisterOptions{
			TermsOfServiceAgreed: true,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to register: %w", err)
		}
		user.Registration = reg
	}

	return client, nil
}

// unfinishedRolloverClient creates a lego ACME client for the account while an account key rollover hasn't finished, and never creates an account
// It signs with the stored key if the ACME server still binds the account to it, or with the new key if the ACME server already applied the rollover
// The user's key and registration are set to the ones the client uses
func (cm *certManager) unfinishedRolloverClient(ctx context.Context, user *User) (*lego.Client, error) {
	client, err := cm.resolveUserAccount(ctx, user)
	if err == nil {
		return client, nil
	}
	if !isAccountDoesNotExist(err) {
		return nil, fmt.Errorf("failed to look up the ACME account: %w", err)
	}

	newKeyUser := &User{
		Email: user.Email,
		key:   user.pendingKey,
	}
	client, err = cm.resolveUserAccount(ctx, newKeyUser)
	if err != nil {
		return nil, fmt.Errorf("the ACME account was found neither with the stored account key nor with the new key of the unfinished rollover - run the 'rollover-account-key' command to check it: %w", err)
	}

	slog.WarnContext(ctx, "The ACME server applied an account key rollover whose new key was not saved - using the new key until the 'rollover-account-key' command is run again to save it")

	user.key = newKeyUser.key
	user.Registration = newKeyUser.Registration

	return client, nil
}

// issueCertificate requests a certificate for the domain that uses the given private key, and saves it in place of any stored certificate for the domain
// If existing is not nil, the saved certificate keeps its ID and creation time
func (cm *certManager) issueCertificate(ctx context.Context, domain string, privateKey crypto.Signer, existing *storage.Certificate) (*storage.Certificate, error) {
	// Get or create user
	user, err := cm.getOrCreateUser(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	// Create lego client
	client, err := cm.createLegoClient(ctx, user)
	if err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}

	// Request certificate
	start := time.Now()

	request := certificate.ObtainRequest{
		Domains:    []string{domain},
		Bundle:     true,
		PrivateKey: privateKey,
	}

	certificates, err := client.Certificate.Obtain(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("failed to obtain certificate: %w", err)
	}

	cm.appMetrics.RecordLetsEncryptRequests(time.Since(start))

	// Parse the certificate to get validity dates
	block, _ := pem.Decode(certificates.Certificate)
	if block == nil {
		return nil, errors.New("failed to decode certificate PEM")
	}

	x509Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Save to database
	newCert := &storage.Certificate{
		Domain:      domain,
		Certificate: certificates.Certificate,
		PrivateKey:  certificates.PrivateKey,
		IssuerCert:  certificates.IssuerCertificate,
		NotBefore:   x509Cert.NotBefore,
		NotAfter:    x509Cert.NotAfter,
	}
	if existing != nil {
		newCert.ID = existing.ID
		newCert.CreatedAt = existing.CreatedAt
	}

	err = cm.storage.SaveCertificate(ctx, newCert)
	if err != nil {
		return nil, fmt.Errorf("failed to save certificate: %w", err)
	}

	return newCert, nil
}

// ObtainCertificate obtains a new certificate for the specified domain
// Concurrent calls for the same domain are collapsed into a single ACME order
func (cm *certManager) ObtainCertificate(ctx context.Context, domain string) (*storage.Certificate, bool, error) {
	res, err, _ := cm.group.Do("obtain:"+domain, func() (any, error) {
		cert, cached, innerErr := cm.obtainCertificate(ctx, domain)
		if innerErr != nil {
			return nil, innerErr
		}
		return obtainResult{cert: cert, cached: cached}, nil
	})
	if err != nil {
		//nolint:wrapcheck
		return nil, false, err
	}

	result, _ := res.(obtainResult)
	return result.cert, result.cached, nil
}

// obtainCertificate performs the actual work of obtaining a certificate
func (cm *certManager) obtainCertificate(ctx context.Context, domain string) (cert *storage.Certificate, cached bool, err error) {
	cfg := config.Get()

	unlock, err := cm.domainLocks.Lock(ctx, domain)
	if err != nil {
		return nil, false, fmt.Errorf("failed to wait for another operation on the certificate: %w", err)
	}
	defer unlock()

	// Check if we already have a valid certificate
	cert, err = cm.storage.GetCertificate(ctx, domain)
	if err != nil {
		return nil, false, fmt.Errorf("failed to check existing certificate: %w", err)
	}

	if cert != nil && time.Until(cert.NotAfter) > time.Duration(cfg.LetsEncrypt.RenewalDays)*24*time.Hour {
		// Certificate is still valid
		return cert, true, nil
	}

	// Generate a private key of the configured type for the certificate
	certificatePrivateKey, err := certcrypto.GeneratePrivateKey(cfg.GetCertificateKeyType())
	if err != nil {
		return nil, false, fmt.Errorf("failed to generate certificate private key: %w", err)
	}

	newCert, err := cm.issueCertificate(ctx, domain, certificatePrivateKey, cert)
	if err != nil {
		return nil, false, err
	}

	return newCert, false, nil
}

// RenewCertificate renews an existing certificate
// Concurrent calls for the same domain are collapsed into a single ACME order
func (cm *certManager) RenewCertificate(ctx context.Context, domain string) (*storage.Certificate, error) {
	res, err, _ := cm.group.Do("renew:"+domain, func() (any, error) {
		return cm.renewCertificate(ctx, domain)
	})
	if err != nil {
		//nolint:wrapcheck
		return nil, err
	}

	cert, _ := res.(*storage.Certificate)
	return cert, nil
}

// renewCertificate performs the actual work of renewing a certificate
func (cm *certManager) renewCertificate(ctx context.Context, domain string) (*storage.Certificate, error) {
	unlock, err := cm.domainLocks.Lock(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to wait for another operation on the certificate: %w", err)
	}
	defer unlock()

	// Get existing certificate
	cert, err := cm.storage.GetCertificate(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate: %w", err)
	}

	if cert == nil {
		return nil, fmt.Errorf("%w for domain '%s'", ErrCertificateNotFound, domain)
	}

	// Refuse to renew a certificate that is not yet due for renewal
	// This prevents a misbehaving client from looping on the renew endpoint and exhausting Let's Encrypt rate limits
	cfg := config.Get()
	if time.Until(cert.NotAfter) > time.Duration(cfg.LetsEncrypt.RenewalDays)*24*time.Hour {
		return nil, fmt.Errorf("%w: certificate for domain '%s' is valid until %s and is only renewed within %d days of expiry", ErrRenewTooSoon, domain, cert.NotAfter.Format(time.RFC3339), cfg.LetsEncrypt.RenewalDays)
	}

	privateKey, reused, err := renewalKey(cert.PrivateKey, cfg.GetCertificateKeyType())
	if err != nil {
		return nil, err
	}
	if !reused {
		slog.InfoContext(ctx, "Renewing certificate with a new private key, because the stored key does not have the configured key type",
			slog.String("domain", domain),
			slog.String("keyType", string(cfg.GetCertificateKeyType())),
		)
	}

	renewed, err := cm.issueCertificate(ctx, domain, privateKey, cert)
	if err != nil {
		return nil, fmt.Errorf("failed to renew certificate: %w", err)
	}

	return renewed, nil
}

// renewalKey returns the private key to use when renewing a certificate whose PEM-encoded key is stored
// The stored key is reused if it has the configured key type, which keeps the public key stable across renewals for consumers that pin it
// Otherwise, a new key of the configured type is generated, so a certificate moves off a key type that is no longer configured (such as P-256) at its next renewal
func renewalKey(storedKeyPEM []byte, keyType certcrypto.KeyType) (key crypto.Signer, reused bool, err error) {
	if len(storedKeyPEM) > 0 {
		stored, parseErr := certcrypto.ParsePEMPrivateKey(storedKeyPEM)
		if parseErr == nil {
			storedType, typeErr := certcrypto.GetPrivateKeyType(stored)
			if typeErr == nil && storedType == keyType {
				return stored, true, nil
			}
		}
	}

	key, err = certcrypto.GeneratePrivateKey(keyType)
	if err != nil {
		return nil, false, fmt.Errorf("failed to generate certificate private key: %w", err)
	}

	return key, false, nil
}

// RekeyCertificate reissues a stored certificate with a new private key of the configured type
// Unlike RenewCertificate, it does not wait for the certificate to be due for renewal, so it is meant to be invoked by operators only
// Concurrent calls for the same domain are collapsed into a single ACME order
func (cm *certManager) RekeyCertificate(ctx context.Context, domain string) (*storage.Certificate, error) {
	res, err, _ := cm.group.Do("rekey:"+domain, func() (any, error) {
		return cm.rekeyCertificate(ctx, domain)
	})
	if err != nil {
		//nolint:wrapcheck
		return nil, err
	}

	cert, _ := res.(*storage.Certificate)
	return cert, nil
}

// rekeyCertificate performs the actual work of reissuing a certificate with a new key
func (cm *certManager) rekeyCertificate(ctx context.Context, domain string) (*storage.Certificate, error) {
	unlock, err := cm.domainLocks.Lock(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to wait for another operation on the certificate: %w", err)
	}
	defer unlock()

	cert, err := cm.storage.GetCertificate(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate: %w", err)
	}

	if cert == nil {
		return nil, fmt.Errorf("%w for domain '%s'", ErrCertificateNotFound, domain)
	}

	privateKey, err := certcrypto.GeneratePrivateKey(config.Get().GetCertificateKeyType())
	if err != nil {
		return nil, fmt.Errorf("failed to generate certificate private key: %w", err)
	}

	rekeyed, err := cm.issueCertificate(ctx, domain, privateKey, cert)
	if err != nil {
		return nil, fmt.Errorf("failed to reissue certificate with a new key: %w", err)
	}

	return rekeyed, nil
}

// RenewExpiringCertificates renews all certificates expiring soon
func (cm *certManager) RenewExpiringCertificates(ctx context.Context) error {
	cfg := config.Get()

	certs, err := cm.storage.GetExpiringCertificates(ctx, cfg.LetsEncrypt.RenewalDays)
	if err != nil {
		return fmt.Errorf("failed to get expiring certificates: %w", err)
	}

	slog.Info("Checking expiring certificates", "count", len(certs), "threshold_days", cfg.LetsEncrypt.RenewalDays)

	for _, cert := range certs {
		domainLogger := slog.With("domain", cert.Domain)
		domainLogger.Info("Renewing certificate", "expires", cert.NotAfter)

		_, err = cm.RenewCertificate(ctx, cert.Domain)
		if errors.Is(err, ErrRenewTooSoon) {
			// Another operation renewed the certificate after the list of expiring certificates was loaded
			domainLogger.Info("Certificate was already renewed")
			continue
		} else if err != nil {
			// Log error but continue with other certificates
			domainLogger.Error("Failed to renew certificate", "error", err)
			continue
		}

		domainLogger.Info("Successfully renewed certificate")
	}

	return nil
}
