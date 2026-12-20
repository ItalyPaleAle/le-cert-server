package certmanager

import (
	"crypto"
	"testing"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/le-cert-server/pkg/config"
	"github.com/italypaleale/le-cert-server/pkg/storage"
)

// newRolloverTestManager creates a certManager that talks to a fake ACME server
func newRolloverTestManager(t *testing.T) (*certManager, *storage.Storage, *fakeACME) {
	t.Helper()

	cm, store := newTestManager(t)
	acmeSrv := newFakeACME(t)
	cm.caDirURL = acmeSrv.DirectoryURL()
	cm.httpClient = acmeSrv.Client()

	return cm, store, acmeSrv
}

// storeP256AccountKey generates a P-256 account key, the type used before P-384 became the default, and saves it as the stored account key
// The directory URL records the ACME server where the key is registered; pass an empty string for a key saved by a version that did not record it
func storeP256AccountKey(t *testing.T, store *storage.Storage, directoryURL string) crypto.Signer {
	t.Helper()

	const keyType = certcrypto.EC256
	key, err := certcrypto.GeneratePrivateKey(keyType)
	require.NoError(t, err)
	keyPEM, err := marshalAccountKey(key)
	require.NoError(t, err)

	err = store.SaveLECredentials(t.Context(), &storage.LECredentials{
		Email:        config.Get().LetsEncrypt.Email,
		KeyType:      string(keyType),
		Key:          keyPEM,
		DirectoryURL: directoryURL,
	})
	require.NoError(t, err)

	return key
}

// registerAccount registers an account for the key on the ACME server and returns its URL
func registerAccount(t *testing.T, cm *certManager, key crypto.Signer) string {
	t.Helper()

	client, err := cm.newACMEClient(&User{key: key})
	require.NoError(t, err)

	reg, err := client.Registration.Register(t.Context(), registration.RegisterOptions{TermsOfServiceAgreed: true})
	require.NoError(t, err)
	require.NotEmpty(t, reg.Location)

	return reg.Location
}

// accountFor returns the URL of the account the ACME server binds to the key, or an empty string if there is none
func accountFor(t *testing.T, cm *certManager, key crypto.Signer) string {
	t.Helper()

	accountURL, _, err := cm.resolveAccount(t.Context(), "", key)
	if isAccountDoesNotExist(err) {
		return ""
	}
	require.NoError(t, err)

	return accountURL
}

// loadCreds returns the stored credentials and the parsed account key
func loadCreds(t *testing.T, store *storage.Storage) (*storage.LECredentials, crypto.Signer) {
	t.Helper()

	creds, err := store.GetLECredentials(t.Context(), config.Get().LetsEncrypt.Email)
	require.NoError(t, err)
	require.NotNil(t, creds)

	key, err := parseAccountKey(creds.Key)
	require.NoError(t, err)

	return creds, key
}

// TestRolloverAccountKey_KeepsAccount verifies that a P-256 account key is replaced with a P-384 key bound to the same account
func TestRolloverAccountKey_KeepsAccount(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	oldKey := storeP256AccountKey(t, store, acmeSrv.DirectoryURL())
	accountURL := registerAccount(t, cm, oldKey)

	res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})

	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, accountURL, res.AccountURL)
	assert.Equal(t, certcrypto.EC256, res.OldKeyType)
	assert.Equal(t, certcrypto.EC384, res.NewKeyType)
	assert.False(t, res.Resumed)

	// The stored key is the new P-384 key, and the rollover is no longer pending
	creds, newKey := loadCreds(t, store)
	newKeyType, err := certcrypto.GetPrivateKeyType(newKey)
	require.NoError(t, err)
	assert.Equal(t, certcrypto.EC384, newKeyType)
	assert.Equal(t, string(certcrypto.EC384), creds.KeyType)
	assert.Equal(t, accountURL, creds.AccountURL)
	assert.Equal(t, acmeSrv.DirectoryURL(), creds.DirectoryURL)
	assert.Empty(t, creds.PendingKey)
	assert.Empty(t, creds.PendingKeyType)

	// The ACME server binds the new key to the same account, and the old key to none
	assert.Equal(t, accountURL, accountFor(t, cm, newKey))
	assert.Empty(t, accountFor(t, cm, oldKey))
	assert.Equal(t, 1, acmeSrv.AccountCount())
	assert.Equal(t, 1, acmeSrv.KeyChanges())
}

// TestRolloverAccountKey_NoStoredKey verifies that a rollover without a stored account key fails
func TestRolloverAccountKey_NoStoredKey(t *testing.T) {
	cm, _, acmeSrv := newRolloverTestManager(t)

	res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})

	require.Error(t, err)
	assert.Nil(t, res)
	assert.Equal(t, 0, acmeSrv.AccountCount())
}

// TestRolloverAccountKey_AccountNotRegistered verifies that a rollover for a key with no account fails without creating an account or saving a pending key
func TestRolloverAccountKey_AccountNotRegistered(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	storeP256AccountKey(t, store, acmeSrv.DirectoryURL())

	res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})

	require.Error(t, err)
	assert.Nil(t, res)
	assert.Equal(t, 0, acmeSrv.AccountCount())

	creds, _ := loadCreds(t, store)
	assert.Empty(t, creds.PendingKey)
}

// TestRolloverAccountKey_ResumesAfterLostResponse verifies that when the ACME server applies a key change but the response is lost, running the rollover again saves the new key without a second key change
func TestRolloverAccountKey_ResumesAfterLostResponse(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	oldKey := storeP256AccountKey(t, store, acmeSrv.DirectoryURL())
	accountURL := registerAccount(t, cm, oldKey)

	// The first run fails after the ACME server applied the key change
	acmeSrv.SetDropKeyChangeResponse(true)
	res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})
	require.ErrorContains(t, err, "did not confirm the account key rollover")
	assert.Nil(t, res)
	assert.Equal(t, 1, acmeSrv.KeyChanges())

	// The old key is still the stored key, and the new one is pending
	creds, storedKey := loadCreds(t, store)
	assert.Equal(t, oldKey.Public(), storedKey.Public())
	require.NotEmpty(t, creds.PendingKey)
	pendingKey, err := parseAccountKey(creds.PendingKey)
	require.NoError(t, err)
	assert.Equal(t, accountURL, accountFor(t, cm, pendingKey))

	// The second run finds the pending key bound to the account and saves it
	acmeSrv.SetDropKeyChangeResponse(false)
	res, err = cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.True(t, res.Resumed)
	assert.Equal(t, accountURL, res.AccountURL)
	assert.Equal(t, certcrypto.EC256, res.OldKeyType)
	assert.Equal(t, certcrypto.EC384, res.NewKeyType)
	assert.Equal(t, 1, acmeSrv.KeyChanges())

	creds, storedKey = loadCreds(t, store)
	assert.Equal(t, pendingKey.Public(), storedKey.Public())
	assert.Empty(t, creds.PendingKey)
	assert.Equal(t, 1, acmeSrv.AccountCount())
}

// TestRolloverAccountKey_DiscardsUnappliedPendingKey verifies that a pending key the ACME server never saw is discarded and a new rollover runs
func TestRolloverAccountKey_DiscardsUnappliedPendingKey(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	oldKey := storeP256AccountKey(t, store, acmeSrv.DirectoryURL())
	accountURL := registerAccount(t, cm, oldKey)

	// Save a pending key, as if an earlier run stopped before sending the key change
	staleKey, err := certcrypto.GeneratePrivateKey(certcrypto.EC384)
	require.NoError(t, err)
	staleKeyPEM, err := marshalAccountKey(staleKey)
	require.NoError(t, err)
	creds, _ := loadCreds(t, store)
	creds.PendingKey = staleKeyPEM
	creds.PendingKeyType = string(certcrypto.EC384)
	err = store.SaveLECredentials(t.Context(), creds)
	require.NoError(t, err)

	res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})

	require.NoError(t, err)
	require.NotNil(t, res)
	assert.False(t, res.Resumed)
	assert.Equal(t, accountURL, res.AccountURL)
	assert.Equal(t, 1, acmeSrv.KeyChanges())

	// The stored key is a new key, not the discarded one
	creds, newKey := loadCreds(t, store)
	assert.NotEqual(t, staleKey.Public(), newKey.Public())
	assert.Empty(t, creds.PendingKey)
	assert.Equal(t, accountURL, accountFor(t, cm, newKey))
	assert.Empty(t, accountFor(t, cm, staleKey))
}

// TestRolloverAccountKey_SecondRolloverKeepsAccount verifies that a rolled-over key can itself be rolled over, so operators can repeat the process
func TestRolloverAccountKey_SecondRolloverKeepsAccount(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	oldKey := storeP256AccountKey(t, store, acmeSrv.DirectoryURL())
	accountURL := registerAccount(t, cm, oldKey)

	_, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})
	require.NoError(t, err)
	res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})
	require.NoError(t, err)

	assert.Equal(t, accountURL, res.AccountURL)
	assert.Equal(t, certcrypto.EC384, res.OldKeyType)
	assert.Equal(t, 2, acmeSrv.KeyChanges())
	assert.Equal(t, 1, acmeSrv.AccountCount())
}

// TestRolloverAccountKey_RefusesKeyFromOtherCA verifies that a key registered with a different ACME server than the configured one is not rolled over, and is left unchanged
func TestRolloverAccountKey_RefusesKeyFromOtherCA(t *testing.T) {
	tests := []struct {
		name         string
		directoryURL string
	}{
		// A key saved by an earlier version is assumed to belong to production Let's Encrypt
		{"key saved by an earlier version", ""},
		{"key registered with another ACME server", lego.DirectoryURLLetsEncrypt},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cm, store, acmeSrv := newRolloverTestManager(t)

			oldKey := storeP256AccountKey(t, store, tc.directoryURL)
			accountURL := registerAccount(t, cm, oldKey)

			res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})

			require.ErrorIs(t, err, ErrAccountOnOtherCA)
			assert.Nil(t, res)
			assert.Equal(t, 0, acmeSrv.KeyChanges())
			assert.Equal(t, accountURL, accountFor(t, cm, oldKey))

			creds, storedKey := loadCreds(t, store)
			assert.Equal(t, oldKey.Public(), storedKey.Public())
			assert.Equal(t, tc.directoryURL, creds.DirectoryURL)
			assert.Empty(t, creds.PendingKey)
		})
	}
}

// TestRolloverAccountKey_AllowOtherCA verifies that a key registered with a different ACME server is rolled over when allowed, and is then recorded as registered with the configured ACME server
func TestRolloverAccountKey_AllowOtherCA(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	oldKey := storeP256AccountKey(t, store, lego.DirectoryURLLetsEncrypt)
	accountURL := registerAccount(t, cm, oldKey)

	res, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{AllowOtherCA: true})

	require.NoError(t, err)
	assert.Equal(t, accountURL, res.AccountURL)
	assert.Equal(t, 1, acmeSrv.KeyChanges())

	creds, newKey := loadCreds(t, store)
	assert.Equal(t, acmeSrv.DirectoryURL(), creds.DirectoryURL)
	assert.Equal(t, accountURL, accountFor(t, cm, newKey))
}

// startUnfinishedRollover stores a P-256 account key registered on the fake ACME server, and runs a rollover whose response is lost after the ACME server applied it
// It returns the old key and the account URL
func startUnfinishedRollover(t *testing.T, cm *certManager, store *storage.Storage, acmeSrv *fakeACME) (crypto.Signer, string) {
	t.Helper()

	oldKey := storeP256AccountKey(t, store, acmeSrv.DirectoryURL())
	accountURL := registerAccount(t, cm, oldKey)

	acmeSrv.SetDropKeyChangeResponse(true)
	_, err := cm.RolloverAccountKey(t.Context(), RolloverAccountKeyOptions{})
	require.Error(t, err)
	acmeSrv.SetDropKeyChangeResponse(false)
	require.Equal(t, 1, acmeSrv.KeyChanges())

	return oldKey, accountURL
}

// TestAccountClient_UnfinishedRolloverUsesNewKey verifies that when the ACME server applied a rollover whose new key wasn't saved, certificate requests use the new key instead of registering the old key as a new account
func TestAccountClient_UnfinishedRolloverUsesNewKey(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)
	oldKey, accountURL := startUnfinishedRollover(t, cm, store, acmeSrv)

	user, err := cm.getOrCreateUser(t.Context())
	require.NoError(t, err)
	require.NotNil(t, user.pendingKey)

	_, err = cm.accountClient(t.Context(), user)
	require.NoError(t, err)

	// The client signs for the original account, with the new key
	require.NotNil(t, user.Registration)
	assert.Equal(t, accountURL, user.Registration.Location)
	assert.Equal(t, user.pendingKey.Public(), user.GetPrivateKey().Public())
	assert.Equal(t, accountURL, accountFor(t, cm, user.pendingKey))

	// No account was created for the old key
	assert.Equal(t, 1, acmeSrv.AccountCount())
	assert.Empty(t, accountFor(t, cm, oldKey))
}

// TestAccountClient_UnappliedRolloverUsesStoredKey verifies that a pending key the ACME server never received doesn't stop certificate requests, which keep using the stored key
func TestAccountClient_UnappliedRolloverUsesStoredKey(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	oldKey := storeP256AccountKey(t, store, acmeSrv.DirectoryURL())
	accountURL := registerAccount(t, cm, oldKey)

	// Save a pending key, as if a rollover stopped before sending the key change
	pendingKey, err := certcrypto.GeneratePrivateKey(certcrypto.EC384)
	require.NoError(t, err)
	pendingKeyPEM, err := marshalAccountKey(pendingKey)
	require.NoError(t, err)
	creds, _ := loadCreds(t, store)
	creds.PendingKey = pendingKeyPEM
	creds.PendingKeyType = string(certcrypto.EC384)
	err = store.SaveLECredentials(t.Context(), creds)
	require.NoError(t, err)

	user, err := cm.getOrCreateUser(t.Context())
	require.NoError(t, err)

	_, err = cm.accountClient(t.Context(), user)
	require.NoError(t, err)

	// The client signs for the account with the stored key
	require.NotNil(t, user.Registration)
	assert.Equal(t, accountURL, user.Registration.Location)
	assert.Equal(t, oldKey.Public(), user.GetPrivateKey().Public())
	assert.Equal(t, 1, acmeSrv.AccountCount())
	assert.Empty(t, accountFor(t, cm, pendingKey))
}

// TestAccountClient_UnfinishedRolloverNeverCreatesAccount verifies that when neither the stored key nor the pending key has an account, certificate requests fail instead of creating an account
func TestAccountClient_UnfinishedRolloverNeverCreatesAccount(t *testing.T) {
	cm, store, acmeSrv := newRolloverTestManager(t)

	storeP256AccountKey(t, store, acmeSrv.DirectoryURL())
	pendingKey, err := certcrypto.GeneratePrivateKey(certcrypto.EC384)
	require.NoError(t, err)
	pendingKeyPEM, err := marshalAccountKey(pendingKey)
	require.NoError(t, err)
	creds, _ := loadCreds(t, store)
	creds.PendingKey = pendingKeyPEM
	creds.PendingKeyType = string(certcrypto.EC384)
	err = store.SaveLECredentials(t.Context(), creds)
	require.NoError(t, err)

	user, err := cm.getOrCreateUser(t.Context())
	require.NoError(t, err)

	_, err = cm.accountClient(t.Context(), user)

	require.Error(t, err)
	assert.Equal(t, 0, acmeSrv.AccountCount())
}

// TestAccountClient_RegistersNewAccount verifies that without an unfinished rollover, the account of a new key is registered
func TestAccountClient_RegistersNewAccount(t *testing.T) {
	cm, _, acmeSrv := newRolloverTestManager(t)

	user, err := cm.getOrCreateUser(t.Context())
	require.NoError(t, err)

	_, err = cm.accountClient(t.Context(), user)

	require.NoError(t, err)
	require.NotNil(t, user.Registration)
	assert.Equal(t, 1, acmeSrv.AccountCount())
	assert.Equal(t, user.Registration.Location, accountFor(t, cm, user.GetPrivateKey()))
}
