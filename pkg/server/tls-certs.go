package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/italypaleale/go-kit/fsnotify"
	kitutils "github.com/italypaleale/go-kit/utils"

	"github.com/italypaleale/le-cert-server/pkg/config"
	"github.com/italypaleale/le-cert-server/pkg/storage"
)

const (
	tlsCertFile   = "tls-cert.pem"
	tlsKeyFile    = "tls-key.pem"
	minTLSVersion = tls.VersionTLS12
)

// Loads the TLS configuration
func (s *Server) loadTLSConfig(ctx context.Context) (tlsConfig *tls.Config, watchFn tlsCertWatchFn, err error) {
	cfg := config.Get()

	tlsConfig = &tls.Config{
		MinVersion: minTLSVersion,
	}

	// Try to load the static certs first
	loaded, watchFn, err := loadStaticTLSCerts(tlsConfig)
	if err != nil {
		return nil, nil, err
	}
	if loaded {
		// We have static certs
		return tlsConfig, watchFn, nil
	}

	// Let's try requesting from Let's Encrypt
	if cfg.Server.TLS.LetsEncryptDomain == "" {
		// There's no domain, so we will just disable TLS
		return nil, nil, nil
	}

	slog.Info("Using server certificate from Let's Encrypt", slog.String("domain", cfg.Server.TLS.LetsEncryptDomain))
	cert, _, err := s.manager.ObtainCertificate(ctx, cfg.Server.TLS.LetsEncryptDomain)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to obtain server certificate from Let's Encrypt: %w", err)
	}

	provider, err := newStoredCertProvider(s.storage, cert)
	if err != nil {
		return nil, nil, err
	}
	tlsConfig.GetCertificate = provider.GetCertificateFn()

	return tlsConfig, provider.Watch, nil
}

// How often the server checks the database for a new copy of its own Let's Encrypt certificate
const storedCertReloadInterval = time.Minute

// storedCertProvider serves the server's own Let's Encrypt certificate, and reloads it from the database when the stored copy changes
// This picks up certificates renewed by the scheduler and reissued by the `rekey` command, which can run in a separate process
type storedCertProvider struct {
	store  *storage.Storage
	domain string

	lock    sync.RWMutex
	tlsCert *tls.Certificate
	// PEM-encoded certificate that tlsCert was built from
	certPEM []byte
}

// newStoredCertProvider creates a storedCertProvider that initially serves the given certificate
func newStoredCertProvider(store *storage.Storage, cert *storage.Certificate) (*storedCertProvider, error) {
	tlsCert, err := cert.GetTLSCertificate()
	if err != nil {
		return nil, fmt.Errorf("failed to obtain tls.Certificate object from the certificate resource: %w", err)
	}

	return &storedCertProvider{
		store:   store,
		domain:  cert.Domain,
		tlsCert: &tlsCert,
		certPEM: cert.Certificate,
	}, nil
}

// GetCertificateFn returns a function that can be used as the GetCertificate property in a tls.Config object
func (p *storedCertProvider) GetCertificateFn() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		p.lock.RLock()
		defer p.lock.RUnlock()

		return p.tlsCert, nil
	}
}

// Reload loads the stored certificate, and starts serving it if it differs from the one being served
// It returns true if the served certificate changed
func (p *storedCertProvider) Reload(ctx context.Context) (bool, error) {
	cert, err := p.store.GetCertificate(ctx, p.domain)
	if err != nil {
		return false, fmt.Errorf("failed to load certificate from the database: %w", err)
	}

	p.lock.RLock()
	unchanged := cert == nil || bytes.Equal(cert.Certificate, p.certPEM)
	p.lock.RUnlock()
	if unchanged {
		// Keep serving the current certificate
		return false, nil
	}

	tlsCert, err := cert.GetTLSCertificate()
	if err != nil {
		return false, fmt.Errorf("failed to parse the stored certificate: %w", err)
	}

	p.lock.Lock()
	p.tlsCert = &tlsCert
	p.certPEM = cert.Certificate
	p.lock.Unlock()

	return true, nil
}

// Watch starts checking (in background) for a new copy of the certificate in the database, and starts serving it when it changes
func (p *storedCertProvider) Watch(ctx context.Context) error {
	go func() {
		ticker := time.NewTicker(storedCertReloadInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				changed, err := p.Reload(ctx)
				if err != nil {
					// Log errors only, and keep serving the current certificate
					slog.ErrorContext(ctx, "Failed to reload the server's TLS certificate", slog.String("domain", p.domain), slog.Any("error", err))
					continue
				}
				if changed {
					slog.InfoContext(ctx, "Reloaded the server's TLS certificate from the database", slog.String("domain", p.domain))
				}

			case <-ctx.Done():
				// Stop on context cancellation
				return
			}
		}
	}()

	return nil
}

func loadStaticTLSCerts(tlsConfig *tls.Config) (ok bool, watchFn tlsCertWatchFn, err error) {
	cfg := config.Get()

	// First, check if we have actual keys
	tlsCert := cfg.Server.TLS.CertPEM
	tlsKey := cfg.Server.TLS.KeyPEM

	// If we don't have actual keys, then we need to load from file and reload when the files change
	if tlsCert == "" && tlsKey == "" {
		// If "tlsPath" is empty, use the folder where the config file is located
		tlsPath := cfg.Server.TLS.Path
		if tlsPath == "" {
			file := cfg.GetLoadedConfigPath()
			if file != "" {
				tlsPath = filepath.Dir(file)
			}
		}

		if tlsPath == "" {
			// No config file loaded, so don't attempt to load TLS certs
			return false, nil, nil
		}

		var provider *tlsCertProvider
		provider, err = newTLSCertProvider(tlsPath)
		if err != nil {
			return false, nil, fmt.Errorf("failed to load TLS certificates from path '%s': %w", tlsPath, err)
		}

		// If newTLSCertProvider returns nil, there are no static TLS certificates
		if provider == nil {
			return false, nil, nil
		}

		slog.Debug("Loaded TLS certificates from disk", slog.String("path", tlsPath))

		tlsConfig.GetCertificate = provider.GetCertificateFn()

		return true, provider.Watch, nil
	}

	// Assume the values from the config file are PEM-encoded certs and key
	if tlsCert == "" || tlsKey == "" {
		// If tlsCert and/or tlsKey is empty, nothing to load
		return false, nil, nil
	}

	cert, err := tls.X509KeyPair([]byte(tlsCert), []byte(tlsKey))
	if err != nil {
		return false, nil, fmt.Errorf("failed to parse TLS certificate or key: %w", err)
	}
	tlsConfig.Certificates = []tls.Certificate{cert}

	slog.Debug("Loaded TLS certificates from PEM values")

	return true, nil, nil
}

type tlsCertWatchFn = func(ctx context.Context) error

type tlsCertProvider struct {
	lock    sync.RWMutex
	tlsCert *tls.Certificate
	path    string
	cert    string
	key     string
}

// Creates a new tlsCertProvider object
// If we cannot find a TLS certificates, the returned object will be nil
func newTLSCertProvider(path string) (*tlsCertProvider, error) {
	var exists bool

	// Check if the certificate and key exist
	cert := filepath.Join(path, tlsCertFile)
	exists, _ = kitutils.FileExists(cert)
	if !exists {
		//nolint:nilnil
		return nil, nil
	}
	key := filepath.Join(path, tlsKeyFile)
	exists, _ = kitutils.FileExists(key)
	if !exists {
		//nolint:nilnil
		return nil, nil
	}

	// Load the certificates initially
	tlsCert, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("failed to read key pair: %w", err)
	}

	return &tlsCertProvider{
		tlsCert: &tlsCert,
		path:    path,
		cert:    cert,
		key:     key,
	}, nil
}

// GetCertificateFn returns a function that can be used as the GetCertificate property in a tls.Config object.
func (p *tlsCertProvider) GetCertificateFn() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		p.lock.RLock()
		defer p.lock.RUnlock()

		return p.tlsCert, nil
	}
}

// Reload the certificate from disk.
func (p *tlsCertProvider) Reload() error {
	tlsCert, err := tls.LoadX509KeyPair(p.cert, p.key)
	if err != nil {
		return fmt.Errorf("failed to read key pair: %w", err)
	}

	p.SetTLSCert(&tlsCert)

	return nil
}

// SetTLSCert updates the TLS certificate object.
func (p *tlsCertProvider) SetTLSCert(tlsCert *tls.Certificate) {
	p.lock.Lock()
	p.tlsCert = tlsCert
	p.lock.Unlock()
}

// Watch starts watching (in background) for changes to the TLS certificate and key on disk, and triggers a reload when that happens.
func (p *tlsCertProvider) Watch(ctx context.Context) error {
	watcher, err := fsnotify.WatchFolder(ctx, p.path)
	if err != nil {
		return fmt.Errorf("failed to start watching for changes on disk: %w", err)
	}

	// Start the background watcher
	go func() {
		var reloadErr error
		for {
			select {
			case <-watcher:
				// Reload
				slog.InfoContext(ctx, "Found changes in folder containing TLS certificates - will reload certificates")
				reloadErr = p.Reload()
				if reloadErr != nil {
					// Log errors only
					slog.ErrorContext(ctx, "Failed to load updated TLS certificates from disk", slog.Any("error", reloadErr))
					continue
				}
				slog.InfoContext(ctx, "TLS certificates have been reloaded")

			case <-ctx.Done():
				// Stop on context cancellation
				return
			}
		}
	}()

	return nil
}
