package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/le-cert-server/pkg/storage"
)

// selfSignedPEM creates a self-signed certificate for testHost with the key, and returns the PEM-encoded certificate and PKCS#8 private key
func selfSignedPEM(t *testing.T, key crypto.Signer) (certPEM []byte, keyPEM []byte) {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: testHost},
		DNSNames:              []string{testHost},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// Host name in the test certificates
const testHost = "le-cert-server.example.com"

// handshake serves TLS with getCertificate on a local listener, connects with a client that trusts rootPEM, and returns the leaf certificate the client received and the negotiated TLS version
func handshake(t *testing.T, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), rootPEM []byte, clientMaxVersion uint16) (*x509.Certificate, uint16, error) {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:     minTLSVersion,
		GetCertificate: getCertificate,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close() //nolint:errcheck
		tlsConn, ok := conn.(*tls.Conn)
		if ok {
			_ = tlsConn.HandshakeContext(t.Context())
		}
	}()

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(rootPEM))

	dialer := &tls.Dialer{
		Config: &tls.Config{
			RootCAs:    roots,
			ServerName: testHost,
			MinVersion: tls.VersionTLS12,
			MaxVersion: clientMaxVersion,
		},
	}
	conn, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		return nil, 0, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer conn.Close() //nolint:errcheck

	tlsConn, ok := conn.(*tls.Conn)
	require.True(t, ok)
	state := tlsConn.ConnectionState()
	return state.PeerCertificates[0], state.Version, nil
}

// curveOf returns the curve of an ECDSA certificate
func curveOf(t *testing.T, cert *x509.Certificate) elliptic.Curve {
	t.Helper()

	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok, "certificate key is %T, not ECDSA", cert.PublicKey)
	return pub.Curve
}

// TestStaticTLSCerts_MLDSA verifies that an externally supplied ML-DSA certificate in the TLS folder is served to TLS 1.3 clients
func TestStaticTLSCerts_MLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	certPEM, keyPEM := selfSignedPEM(t, key)

	// The PEM values that can be set in the configuration are parsed the same way
	_, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	dir := t.TempDir()
	err = os.WriteFile(filepath.Join(dir, tlsCertFile), certPEM, 0o600)
	require.NoError(t, err)
	err = os.WriteFile(filepath.Join(dir, tlsKeyFile), keyPEM, 0o600)
	require.NoError(t, err)

	provider, err := newTLSCertProvider(dir)
	require.NoError(t, err)
	require.NotNil(t, provider)

	leaf, version, err := handshake(t, provider.GetCertificateFn(), certPEM, tls.VersionTLS13)
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS13), version)
	assert.Equal(t, x509.MLDSA, leaf.PublicKeyAlgorithm)
	assert.Equal(t, x509.MLDSA65, leaf.SignatureAlgorithm)

	// ML-DSA signature schemes are defined for TLS 1.3 only, so clients limited to TLS 1.2 cannot connect to a server that only has an ML-DSA certificate
	_, _, err = handshake(t, provider.GetCertificateFn(), certPEM, tls.VersionTLS12)
	require.Error(t, err)
}

// TestStoredCertProvider_Reload verifies that the server's own Let's Encrypt certificate is replaced when a new copy is stored
func TestStoredCertProvider_Reload(t *testing.T) {
	store, err := storage.NewStorage("file:" + strings.ReplaceAll(t.Name(), "/", "_") + "?mode=memory&cache=shared")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	err = store.Init(t.Context())
	require.NoError(t, err)

	saveCert := func(key crypto.Signer) []byte {
		certPEM, keyPEM := selfSignedPEM(t, key)
		err = store.SaveCertificate(t.Context(), &storage.Certificate{
			Domain:      testHost,
			Certificate: certPEM,
			PrivateKey:  keyPEM,
			NotBefore:   time.Now().UTC().Truncate(time.Second),
			NotAfter:    time.Now().UTC().Truncate(time.Second).Add(90 * 24 * time.Hour),
		})
		require.NoError(t, err)
		return certPEM
	}

	// Start with a P-256 certificate
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	oldCertPEM := saveCert(oldKey)
	stored, err := store.GetCertificate(t.Context(), testHost)
	require.NoError(t, err)

	provider, err := newStoredCertProvider(store, stored)
	require.NoError(t, err)

	leaf, _, err := handshake(t, provider.GetCertificateFn(), oldCertPEM, tls.VersionTLS13)
	require.NoError(t, err)
	assert.Equal(t, elliptic.P256(), curveOf(t, leaf))

	// Nothing changes while the stored certificate is the same
	changed, err := provider.Reload(t.Context())
	require.NoError(t, err)
	assert.False(t, changed)

	// After the certificate is rekeyed with P-384, the next reload serves the new certificate
	newKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	newCertPEM := saveCert(newKey)

	changed, err = provider.Reload(t.Context())
	require.NoError(t, err)
	assert.True(t, changed)

	leaf, _, err = handshake(t, provider.GetCertificateFn(), newCertPEM, tls.VersionTLS13)
	require.NoError(t, err)
	assert.Equal(t, elliptic.P384(), curveOf(t, leaf))
}

// TestStoredCertProvider_KeepsServingOnBadCertificate verifies that a stored certificate that can't be parsed doesn't replace the one being served
func TestStoredCertProvider_KeepsServingOnBadCertificate(t *testing.T) {
	store, err := storage.NewStorage("file:" + strings.ReplaceAll(t.Name(), "/", "_") + "?mode=memory&cache=shared")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	err = store.Init(t.Context())
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	certPEM, keyPEM := selfSignedPEM(t, key)
	cert := &storage.Certificate{
		Domain:      testHost,
		Certificate: certPEM,
		PrivateKey:  keyPEM,
		NotBefore:   time.Now().UTC().Truncate(time.Second),
		NotAfter:    time.Now().UTC().Truncate(time.Second).Add(90 * 24 * time.Hour),
	}
	provider, err := newStoredCertProvider(store, cert)
	require.NoError(t, err)

	cert.Certificate = []byte("not a certificate")
	err = store.SaveCertificate(t.Context(), cert)
	require.NoError(t, err)

	changed, err := provider.Reload(t.Context())
	require.Error(t, err)
	assert.False(t, changed)

	leaf, _, err := handshake(t, provider.GetCertificateFn(), certPEM, tls.VersionTLS13)
	require.NoError(t, err)
	assert.Equal(t, elliptic.P384(), curveOf(t, leaf))
}
