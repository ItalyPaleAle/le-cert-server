package certmanager

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/lego"

	"github.com/italypaleale/le-cert-server/pkg/config"
	"github.com/italypaleale/le-cert-server/pkg/storage"
)

// Key type of ACME account keys
// The account key only signs requests to Let's Encrypt and is never seen by TLS clients, so there is no compatibility reason to offer other types
const accountKeyType = certcrypto.EC384

// ErrAccountOnOtherCA is returned when rolling over an account key that belongs to an account on a different ACME server than the configured one
var ErrAccountOnOtherCA = errors.New("the stored account key belongs to an account on a different ACME server")

// accountDirectoryURL returns the URL of the directory of the ACME server where the stored account key is registered
// Keys saved by versions that did not record it are assumed to belong to production Let's Encrypt, which is where deployments usually run
func accountDirectoryURL(creds *storage.LECredentials) string {
	if creds.DirectoryURL == "" {
		return lego.DirectoryURLLetsEncrypt
	}
	return creds.DirectoryURL
}

// RolloverAccountKey replaces the ACME account key with a new P-384 key, using the ACME key change flow (RFC 8555, section 7.3.5)
// The account (so its registration) stays the same: only the key bound to it changes
//
// The new key is saved as pending before the key change is sent, so a rollover that the ACME server applies but whose response is lost can be finished by running this again
// When a pending key exists, this first checks whether the ACME server already binds it to the account: if so, it saves it as the account key and stops, if not, it discards it and starts a new rollover
//
// The stored key is used by the server for the ACME server it was registered with, so this refuses to roll it over on a different ACME server, unless opts.AllowOtherCA is set
// Otherwise, rolling over the production key while staging is configured would leave the production account with a key le-cert-server no longer has
func (cm *certManager) RolloverAccountKey(ctx context.Context, opts RolloverAccountKeyOptions) (*AccountKeyRolloverResult, error) {
	cfg := config.Get()

	creds, err := cm.storage.GetLECredentials(ctx, cfg.LetsEncrypt.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to get Let's Encrypt credentials: %w", err)
	}
	if creds == nil {
		return nil, fmt.Errorf("no ACME account key is stored for '%s', so there is nothing to roll over - a new account gets a P-384 key when the first certificate is requested", cfg.LetsEncrypt.Email)
	}

	dirURL := cm.directoryURL()
	keyDirURL := accountDirectoryURL(creds)
	if keyDirURL != dirURL {
		if !opts.AllowOtherCA {
			return nil, fmt.Errorf("%w: the key is registered with '%s', but the configuration uses '%s' - rolling it over here would leave the account on '%s' with a key that is no longer stored. If this database is a copy made for testing, run the command with --allow-other-ca", ErrAccountOnOtherCA, keyDirURL, dirURL, keyDirURL)
		}

		slog.WarnContext(ctx, "Rolling over an account key that is registered with a different ACME server - the new key will only be valid on the configured ACME server",
			slog.String("keyDirectory", keyDirURL),
			slog.String("directory", dirURL),
		)
	}

	oldKey, err := parseAccountKey(creds.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the stored account key: %w", err)
	}
	oldKeyType, err := certcrypto.GetPrivateKeyType(oldKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get the stored account key type: %w", err)
	}

	// Finish a rollover that an earlier run started, if the ACME server applied it
	if len(creds.PendingKey) > 0 {
		var (
			res     *AccountKeyRolloverResult
			applied bool
		)
		res, applied, err = cm.resumeAccountKeyRollover(ctx, creds, oldKeyType)
		if err != nil {
			return nil, err
		}
		if applied {
			return res, nil
		}
	}

	// Look up the account with the current key
	// This never creates an account: rolling over a key that isn't registered would leave the existing registration behind
	accountURL, client, err := cm.resolveAccount(ctx, cfg.LetsEncrypt.Email, oldKey)
	if err != nil {
		return nil, fmt.Errorf("failed to find the ACME account for the stored account key: %w", err)
	}

	// Generate the new key and save it as pending before sending the key change
	newKeyType := accountKeyType
	newKey, err := certcrypto.GeneratePrivateKey(newKeyType)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the new account key: %w", err)
	}

	newKeyPEM, err := marshalAccountKey(newKey)
	if err != nil {
		return nil, err
	}

	creds.AccountURL = accountURL
	creds.PendingKey = newKeyPEM
	creds.PendingKeyType = string(newKeyType)
	err = cm.storage.SaveLECredentials(ctx, creds)
	if err != nil {
		return nil, fmt.Errorf("failed to save the new account key before the rollover: %w", err)
	}

	slog.InfoContext(ctx, "Rolling over the ACME account key",
		slog.String("account", accountURL),
		slog.String("oldKeyType", string(oldKeyType)),
		slog.String("newKeyType", string(newKeyType)),
	)

	err = client.Registration.KeyRollover(ctx, newKey)
	if err != nil {
		return nil, fmt.Errorf("the ACME server did not confirm the account key rollover - run the command again to check whether it was applied and finish it: %w", err)
	}

	// Confirm that the new key is bound to the same account
	newKeyURL, _, err := cm.resolveAccount(ctx, cfg.LetsEncrypt.Email, newKey)
	if err != nil {
		return nil, fmt.Errorf("the ACME server accepted the account key rollover, but the account could not be found with the new key - run the command again to check and finish it: %w", err)
	}
	if newKeyURL != accountURL {
		return nil, fmt.Errorf("the new account key is bound to account '%s' instead of '%s'", newKeyURL, accountURL)
	}

	err = cm.promotePendingAccountKey(ctx, creds, accountURL, dirURL)
	if err != nil {
		return nil, err
	}

	return &AccountKeyRolloverResult{
		AccountURL: accountURL,
		OldKeyType: oldKeyType,
		NewKeyType: newKeyType,
	}, nil
}

// resumeAccountKeyRollover checks whether the ACME server binds the pending key saved by an earlier rollover to the account
// If it does, it saves the pending key as the account key and returns applied=true
// If the ACME server has no account for the pending key, the earlier rollover was never applied, and it returns applied=false so a new rollover can start
func (cm *certManager) resumeAccountKeyRollover(ctx context.Context, creds *storage.LECredentials, oldKeyType certcrypto.KeyType) (res *AccountKeyRolloverResult, applied bool, err error) {
	pendingKey, err := parseAccountKey(creds.PendingKey)
	if err != nil {
		return nil, false, fmt.Errorf("failed to parse the pending account key: %w", err)
	}
	pendingKeyType, err := certcrypto.GetPrivateKeyType(pendingKey)
	if err != nil {
		return nil, false, fmt.Errorf("failed to get the pending account key type: %w", err)
	}

	pendingURL, _, err := cm.resolveAccount(ctx, creds.Email, pendingKey)
	if isAccountDoesNotExist(err) {
		slog.InfoContext(ctx, "Discarding the account key saved by an earlier rollover, because the ACME server did not apply that rollover")
		return nil, false, nil
	} else if err != nil {
		return nil, false, fmt.Errorf("failed to check whether an earlier account key rollover was applied: %w", err)
	}

	// The pending key was generated by le-cert-server and is not shared, so finding an account for it means the earlier rollover was applied
	// Still, refuse to switch accounts if it resolves to a different account than the one being rolled over
	if creds.AccountURL != "" && pendingURL != creds.AccountURL {
		return nil, false, fmt.Errorf("the pending account key is bound to account '%s' instead of '%s'", pendingURL, creds.AccountURL)
	}

	slog.InfoContext(ctx, "The ACME server applied an earlier account key rollover - saving the new key", slog.String("account", pendingURL))

	err = cm.promotePendingAccountKey(ctx, creds, pendingURL, cm.directoryURL())
	if err != nil {
		return nil, false, err
	}

	return &AccountKeyRolloverResult{
		AccountURL: pendingURL,
		OldKeyType: oldKeyType,
		NewKeyType: pendingKeyType,
		Resumed:    true,
	}, true, nil
}

// promotePendingAccountKey makes the pending key the account key and saves the credentials
// The directory URL is the one of the ACME server that applied the rollover, which is the only one where the new key is registered
func (cm *certManager) promotePendingAccountKey(ctx context.Context, creds *storage.LECredentials, accountURL string, dirURL string) error {
	creds.Key = creds.PendingKey
	creds.KeyType = creds.PendingKeyType
	creds.AccountURL = accountURL
	creds.DirectoryURL = dirURL
	creds.PendingKey = nil
	creds.PendingKeyType = ""

	err := cm.storage.SaveLECredentials(ctx, creds)
	if err != nil {
		// The pending key is still in the database, so running the command again finishes the rollover
		return fmt.Errorf("the ACME server applied the account key rollover, but saving the new key failed - run the command again to save it: %w", err)
	}

	return nil
}

// resolveAccount looks up the ACME account bound to the key without creating one, and returns the account URL and a client that signs requests for it with the key
func (cm *certManager) resolveAccount(ctx context.Context, email string, key crypto.Signer) (string, *lego.Client, error) {
	user := &User{
		Email: email,
		key:   key,
	}

	client, err := cm.resolveUserAccount(ctx, user)
	if err != nil {
		return "", nil, err
	}

	return user.Registration.Location, client, nil
}

// resolveUserAccount looks up the ACME account bound to the user's key without creating one, sets it as the user's registration, and returns a client that signs requests for it with the key
func (cm *certManager) resolveUserAccount(ctx context.Context, user *User) (*lego.Client, error) {
	client, err := cm.newACMEClient(user)
	if err != nil {
		return nil, err
	}

	reg, err := client.Registration.ResolveAccountByKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to look up the ACME account: %w", err)
	}
	if reg.Location == "" {
		return nil, errors.New("the ACME server did not return the account URL")
	}
	user.Registration = reg

	return client, nil
}

// isAccountDoesNotExist returns true if the error is an ACME "accountDoesNotExist" problem
func isAccountDoesNotExist(err error) bool {
	pd, ok := errors.AsType[*acme.ProblemDetails](err)
	return ok && pd.Type == acme.AccountDoesNotExistErrorType
}
