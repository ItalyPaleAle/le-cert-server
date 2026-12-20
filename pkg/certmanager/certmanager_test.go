package certmanager

import (
	"context"
	"crypto"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/lego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/le-cert-server/pkg/config"
	"github.com/italypaleale/le-cert-server/pkg/storage"
)

// newTestManager creates a certManager backed by an in-memory SQLite storage
// The database name is derived from the test name so concurrent tests stay isolated
// The default global config sets LetsEncrypt.RenewalDays to 30, which these tests rely on
func newTestManager(t *testing.T) (*certManager, *storage.Storage) {
	t.Helper()

	dbName := strings.ReplaceAll(t.Name(), "/", "_")
	store, err := storage.NewStorage("file:" + dbName + "?mode=memory&cache=shared")
	require.NoError(t, err)

	err = store.Init(t.Context())
	require.NoError(t, err)

	cm := &certManager{storage: store}
	return cm, store
}

// testCertificate returns a certificate valid for the given duration from now
func testCertificate(domain string, validFor time.Duration) *storage.Certificate {
	now := time.Now().UTC().Truncate(time.Second)
	return &storage.Certificate{
		Domain:      domain,
		Certificate: []byte("CERT-" + domain),
		PrivateKey:  []byte("KEY-" + domain),
		IssuerCert:  []byte("ISSUER-" + domain),
		NotBefore:   now,
		NotAfter:    now.Add(validFor),
	}
}

// TestObtainCertificate_ReturnsCachedWhenValid verifies that a still-valid certificate
// is returned from storage without contacting Let's Encrypt
func TestObtainCertificate_ReturnsCachedWhenValid(t *testing.T) {
	cm, store := newTestManager(t)

	// A certificate that expires well beyond the 30-day renewal threshold
	err := store.SaveCertificate(t.Context(), testCertificate("example.com", 60*24*time.Hour))
	require.NoError(t, err)

	cert, cached, err := cm.ObtainCertificate(t.Context(), "example.com")

	require.NoError(t, err)
	assert.True(t, cached)
	require.NotNil(t, cert)
	assert.Equal(t, "example.com", cert.Domain)
}

// TestRenewCertificate_NotFound verifies renewing an unknown domain returns an error
// that is not the "too soon" guard
func TestRenewCertificate_NotFound(t *testing.T) {
	cm, _ := newTestManager(t)

	cert, err := cm.RenewCertificate(t.Context(), "missing.example.com")

	require.Error(t, err)
	assert.Nil(t, cert)
	assert.NotErrorIs(t, err, ErrRenewTooSoon)
}

// TestRenewCertificate_TooSoon verifies that renewing a certificate that is not yet
// due for renewal is refused with ErrRenewTooSoon, before any Let's Encrypt call
func TestRenewCertificate_TooSoon(t *testing.T) {
	cm, store := newTestManager(t)

	// A fresh certificate, far from the 30-day renewal threshold
	err := store.SaveCertificate(t.Context(), testCertificate("example.com", 60*24*time.Hour))
	require.NoError(t, err)

	cert, err := cm.RenewCertificate(t.Context(), "example.com")

	require.Error(t, err)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrRenewTooSoon)
}

// TestRekeyCertificate_NotFound verifies that rekeying an unknown domain fails before any Let's Encrypt call
func TestRekeyCertificate_NotFound(t *testing.T) {
	cm, _ := newTestManager(t)

	cert, err := cm.RekeyCertificate(t.Context(), "missing.example.com")

	require.Error(t, err)
	assert.Nil(t, cert)
	assert.ErrorIs(t, err, ErrCertificateNotFound)
}

// keyPEM generates a private key of the given type and returns it PEM-encoded, as lego stores certificate keys
func keyPEM(t *testing.T, keyType certcrypto.KeyType) []byte {
	t.Helper()

	key, err := certcrypto.GeneratePrivateKey(keyType)
	require.NoError(t, err)
	return certcrypto.PEMEncode(key)
}

// TestRenewalKey verifies which private key a renewal uses
func TestRenewalKey(t *testing.T) {
	tests := []struct {
		name       string
		stored     []byte
		keyType    certcrypto.KeyType
		wantReused bool
	}{
		{"stored key has the configured type", keyPEM(t, certcrypto.EC384), certcrypto.EC384, true},
		{"stored RSA key has the configured type", keyPEM(t, certcrypto.RSA3072), certcrypto.RSA3072, true},
		{"stored P-256 key is replaced", keyPEM(t, certcrypto.EC256), certcrypto.EC384, false},
		{"stored P-384 key is replaced when RSA is configured", keyPEM(t, certcrypto.EC384), certcrypto.RSA3072, false},
		{"stored RSA-2048 key has the configured type", keyPEM(t, certcrypto.RSA2048), certcrypto.RSA2048, true},
		{"stored RSA-2048 key is replaced when RSA-3072 is configured", keyPEM(t, certcrypto.RSA2048), certcrypto.RSA3072, false},
		{"unparseable stored key is replaced", []byte("not a key"), certcrypto.EC384, false},
		{"missing stored key is replaced", nil, certcrypto.EC384, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, reused, err := renewalKey(tc.stored, tc.keyType)

			require.NoError(t, err)
			assert.Equal(t, tc.wantReused, reused)

			kt, err := certcrypto.GetPrivateKeyType(key)
			require.NoError(t, err)
			assert.Equal(t, tc.keyType, kt)

			if tc.wantReused {
				stored, err := certcrypto.ParsePEMPrivateKey(tc.stored)
				require.NoError(t, err)
				assert.Equal(t, stored.Public(), key.Public())
			}
		})
	}
}

// TestPrivateKeyType verifies that the key type of a stored certificate key is detected
func TestPrivateKeyType(t *testing.T) {
	kt, err := PrivateKeyType(keyPEM(t, certcrypto.EC256))
	require.NoError(t, err)
	assert.Equal(t, certcrypto.EC256, kt)

	kt, err = PrivateKeyType(keyPEM(t, certcrypto.RSA3072))
	require.NoError(t, err)
	assert.Equal(t, certcrypto.RSA3072, kt)

	_, err = PrivateKeyType([]byte("not a key"))
	require.Error(t, err)
}

// TestGetOrCreateUser_NewAccountKeyIsP384 verifies that a new ACME account key uses the default P-384 key type
func TestGetOrCreateUser_NewAccountKeyIsP384(t *testing.T) {
	cm, store := newTestManager(t)

	user, err := cm.getOrCreateUser(t.Context())
	require.NoError(t, err)

	kt, err := certcrypto.GetPrivateKeyType(user.GetPrivateKey())
	require.NoError(t, err)
	assert.Equal(t, certcrypto.EC384, kt)

	// The key is saved, and loaded again on the next call
	creds, err := store.GetLECredentials(t.Context(), user.Email)
	require.NoError(t, err)
	require.NotNil(t, creds)
	assert.Equal(t, string(certcrypto.EC384), creds.KeyType)
	assert.Equal(t, lego.DirectoryURLLetsEncrypt, creds.DirectoryURL)

	again, err := cm.getOrCreateUser(t.Context())
	require.NoError(t, err)
	assert.Equal(t, user.GetPrivateKey().Public(), again.GetPrivateKey().Public())
}

// TestGetOrCreateUser_KeepsExistingP256Key verifies that an existing P-256 account key keeps working until it is rolled over
func TestGetOrCreateUser_KeepsExistingP256Key(t *testing.T) {
	cm, store := newTestManager(t)

	existing := storeP256AccountKey(t, store, "")

	user, err := cm.getOrCreateUser(t.Context())
	require.NoError(t, err)
	assert.Equal(t, existing.Public(), user.GetPrivateKey().Public())
}

// TestGetOrCreateUser_ConcurrentCallsShareKey verifies that concurrent requests on a new database all use the same account key, instead of each saving its own and leaving accounts behind
func TestGetOrCreateUser_ConcurrentCallsShareKey(t *testing.T) {
	// Use a database file, which supports concurrent writers through its busy timeout
	store, err := storage.NewStorage(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	err = store.Init(t.Context())
	require.NoError(t, err)
	cm := &certManager{storage: store}

	const n = 8
	keys := make([]crypto.PublicKey, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			user, userErr := cm.getOrCreateUser(t.Context())
			errs[i] = userErr
			if userErr == nil {
				keys[i] = user.GetPrivateKey().Public()
			}
		})
	}
	wg.Wait()

	creds, err := store.GetLECredentials(t.Context(), config.Get().LetsEncrypt.Email)
	require.NoError(t, err)
	require.NotNil(t, creds)
	stored, err := parseAccountKey(creds.Key)
	require.NoError(t, err)

	for i := range n {
		require.NoError(t, errs[i])
		assert.Equal(t, stored.Public(), keys[i])
	}
}

// TestDomainLocks verifies that operations on the same domain wait for each other, and operations on different domains don't
func TestDomainLocks(t *testing.T) {
	var locks domainLocks

	unlockA, err := locks.Lock(t.Context(), "a.example.com")
	require.NoError(t, err)

	// Another domain isn't blocked
	unlockB, err := locks.Lock(t.Context(), "b.example.com")
	require.NoError(t, err)
	unlockB()

	// The same domain waits until the lock is released, or the context is canceled
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = locks.Lock(ctx, "a.example.com")
	require.ErrorIs(t, err, context.DeadlineExceeded)

	unlockA()
	unlockA, err = locks.Lock(t.Context(), "a.example.com")
	require.NoError(t, err)
	unlockA()
}

// TestRenewCertificate_WaitsForOtherOperation verifies that a renewal that starts while another operation on the same domain is running finds the certificate that operation saved, instead of starting a second ACME order
func TestRenewCertificate_WaitsForOtherOperation(t *testing.T) {
	// The fake ACME server makes a renewal that doesn't wait fail without reaching Let's Encrypt
	cm, store, _ := newRolloverTestManager(t)

	// A certificate that is due for renewal
	err := store.SaveCertificate(t.Context(), testCertificate("www.example.com", 10*24*time.Hour))
	require.NoError(t, err)

	// Another operation, such as an obtain, holds the domain
	unlock, err := cm.domainLocks.Lock(t.Context(), "www.example.com")
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		_, renewErr := cm.RenewCertificate(t.Context(), "www.example.com")
		errCh <- renewErr
	}()

	select {
	case err = <-errCh:
		unlock()
		t.Fatalf("the renewal did not wait for the other operation: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	// The other operation saves a renewed certificate and finishes
	err = store.SaveCertificate(t.Context(), testCertificate("www.example.com", 90*24*time.Hour))
	require.NoError(t, err)
	unlock()

	err = <-errCh
	require.ErrorIs(t, err, ErrRenewTooSoon)
}
