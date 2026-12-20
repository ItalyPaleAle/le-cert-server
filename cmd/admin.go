package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"

	"github.com/italypaleale/go-kit/signals"

	"github.com/italypaleale/le-cert-server/pkg/certmanager"
	"github.com/italypaleale/le-cert-server/pkg/config"
	"github.com/italypaleale/le-cert-server/pkg/storage"
)

// adminCommandFn is an operator command that runs against the configured database and ACME account, and then exits
type adminCommandFn func(ctx context.Context, log *slog.Logger, store *storage.Storage, mgr certmanager.CertManager, args []string) error

// Admin commands, keyed by the name passed as the first argument
// They use the same configuration file and database as the server, and can run while the server is running
var adminCommands = map[string]adminCommandFn{
	"rollover-account-key": rolloverAccountKeyCommand,
	"rekey":                rekeyCommand,
}

// runAdminCommand initializes the configuration, the logger and the storage, runs the command, and returns the process exit code
func runAdminCommand(name string, command adminCommandFn, args []string) int {
	cfg, log, shutdowns := initApp()
	defer shutdowns.Run(log)

	log = log.With(slog.String("command", name))

	ctx := signals.SignalContext(context.Background())

	// Commands work on the server's existing database, so don't create a new one
	// A relative database path is resolved from the working directory, so running a command from another folder would otherwise open an empty database
	dbFile, err := storage.DatabaseFile(cfg.Database.Path)
	if err != nil {
		log.Error("Invalid database path", slog.Any("error", err))
		return 1
	}
	if dbFile != "" {
		_, err = os.Stat(dbFile)
		if errors.Is(err, fs.ErrNotExist) {
			log.Error("The database file does not exist - run the command from the server's working directory, or set 'database.path' to an absolute path", slog.String("path", dbFile))
			return 1
		} else if err != nil {
			log.Error("Failed to check the database file", slog.String("path", dbFile), slog.Any("error", err))
			return 1
		}
	}

	log.Info("Using the server's configuration and database",
		slog.String("config", cfg.GetLoadedConfigPath()),
		slog.String("database", dbFile),
	)

	store, err := storage.NewStorage(cfg.Database.Path)
	if err != nil {
		log.Error("Failed to create storage", slog.Any("error", err))
		return 1
	}
	defer store.Close() //nolint:errcheck

	err = store.Init(ctx)
	if err != nil {
		log.Error("Failed to init storage", slog.Any("error", err))
		return 1
	}

	mgr, err := certmanager.NewCertManager(store, nil)
	if err != nil {
		log.Error("Failed to create certificate manager", slog.Any("error", err))
		return 1
	}

	err = command(ctx, log, store, mgr, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		log.Error("Command failed", slog.Any("error", err))
		return 1
	}

	return 0
}

// rolloverAccountKeyCommand replaces the ACME account key with a new P-384 key, keeping the same account
func rolloverAccountKeyCommand(ctx context.Context, log *slog.Logger, _ *storage.Storage, mgr certmanager.CertManager, args []string) error {
	flags := flag.NewFlagSet("rollover-account-key", flag.ContinueOnError)
	allowOtherCA := flags.Bool("allow-other-ca", false, "Roll over the key even if it is registered with a different ACME server than the configured one, such as production Let's Encrypt when staging is configured. Use it only on a copy of the database made for testing")
	flags.Usage = func() {
		_, _ = fmt.Fprint(flags.Output(), `Usage: le-cert-server rollover-account-key [--allow-other-ca]
Replaces the ACME account key with a new P-384 key, keeping the same account.
If a rollover was interrupted, running this again finishes it.
`)
		flags.PrintDefaults()
	}
	err := flags.Parse(args)
	if err != nil {
		return err //nolint:wrapcheck
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}

	res, err := mgr.RolloverAccountKey(ctx, certmanager.RolloverAccountKeyOptions{
		AllowOtherCA: *allowOtherCA,
	})
	if err != nil {
		return fmt.Errorf("account key rollover failed: %w", err)
	}

	log.Info("ACME account key rolled over",
		slog.String("account", res.AccountURL),
		slog.String("oldKeyType", string(res.OldKeyType)),
		slog.String("newKeyType", string(res.NewKeyType)),
		slog.Bool("resumed", res.Resumed),
	)

	return nil
}

// rekeyTarget is a stored certificate that the rekey command reissues
type rekeyTarget struct {
	domain  string
	keyType string
}

// rekeyCommand reissues stored certificates with new private keys of the type set in `letsEncrypt.keyType`, even if they are still valid
func rekeyCommand(ctx context.Context, log *slog.Logger, store *storage.Storage, mgr certmanager.CertManager, args []string) error {
	flags := flag.NewFlagSet("rekey", flag.ContinueOnError)
	outdated := flags.Bool("outdated", false, "Reissue every stored certificate whose private key is not of the type set in 'letsEncrypt.keyType'")
	dryRun := flags.Bool("dry-run", false, "List the certificates that would be reissued and their current key type, without reissuing them")
	flags.Usage = func() {
		_, _ = fmt.Fprint(flags.Output(), `Usage: le-cert-server rekey [--dry-run] <domain>...
       le-cert-server rekey [--dry-run] --outdated
Reissues stored certificates with new private keys of the type set in 'letsEncrypt.keyType', even if they are still valid.
Clients receive the new certificate the next time they request it from the API.
Flags must come before the domains.
`)
		flags.PrintDefaults()
	}
	err := flags.Parse(args)
	if err != nil {
		return err //nolint:wrapcheck
	}

	switch {
	case *outdated && flags.NArg() > 0:
		flags.Usage()
		return errors.New("pass either domains or --outdated, not both")
	case !*outdated && flags.NArg() == 0:
		flags.Usage()
		return errors.New("pass the domains to rekey, or --outdated")
	}

	var targets []rekeyTarget
	if *outdated {
		targets, err = outdatedCertificates(ctx, log, store)
	} else {
		targets, err = namedCertificates(ctx, store, flags.Args())
	}
	if err != nil {
		return err
	}

	newKeyType := string(config.Get().GetCertificateKeyType())
	if len(targets) == 0 {
		log.Info("No certificates to reissue", slog.String("keyType", newKeyType))
		return nil
	}

	if *dryRun {
		for _, t := range targets {
			log.Info("Would reissue certificate with a new key",
				slog.String("domain", t.domain),
				slog.String("currentKeyType", t.keyType),
				slog.String("newKeyType", newKeyType),
			)
		}
		return nil
	}

	// Reissue the certificates one at a time, continuing after failures so one domain doesn't block the others
	// Re-running the command with --outdated retries only the certificates that still have the old key type
	var failed int
	for _, t := range targets {
		domainLog := log.With(slog.String("domain", t.domain))
		domainLog.Info("Reissuing certificate with a new key",
			slog.String("currentKeyType", t.keyType),
			slog.String("newKeyType", newKeyType),
		)

		var cert *storage.Certificate
		cert, err = mgr.RekeyCertificate(ctx, t.domain)
		if err != nil {
			domainLog.Error("Failed to reissue certificate", slog.Any("error", err))
			failed++
			continue
		}

		domainLog.Info("Reissued certificate with a new key",
			slog.String("keyType", keyTypeOf(cert.PrivateKey)),
			slog.Time("notAfter", cert.NotAfter),
		)
	}

	if failed > 0 {
		return fmt.Errorf("%d of %d certificates could not be reissued", failed, len(targets))
	}

	return nil
}

// outdatedCertificates returns the stored certificates whose private key is not of the configured key type
func outdatedCertificates(ctx context.Context, log *slog.Logger, store *storage.Storage) ([]rekeyTarget, error) {
	certs, err := store.ListCertificates(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list certificates: %w", err)
	}

	want := config.Get().GetCertificateKeyType()
	targets := make([]rekeyTarget, 0, len(certs))
	for _, cert := range certs {
		kt, err := certmanager.PrivateKeyType(cert.PrivateKey)
		if err != nil {
			// A key that can't be parsed can't be the configured type either, so it gets replaced
			log.Warn("Could not determine the key type of a stored certificate - it will be reissued", slog.String("domain", cert.Domain), slog.Any("error", err))
		} else if kt == want {
			continue
		}

		targets = append(targets, rekeyTarget{
			domain:  cert.Domain,
			keyType: keyTypeOf(cert.PrivateKey),
		})
	}

	return targets, nil
}

// namedCertificates returns the stored certificates for the given domains, and fails if any is not stored
func namedCertificates(ctx context.Context, store *storage.Storage, domains []string) ([]rekeyTarget, error) {
	targets := make([]rekeyTarget, 0, len(domains))
	for _, domain := range domains {
		cert, err := store.GetCertificate(ctx, domain)
		if err != nil {
			return nil, fmt.Errorf("failed to get certificate for domain '%s': %w", domain, err)
		}
		if cert == nil {
			return nil, fmt.Errorf("%w for domain '%s'", certmanager.ErrCertificateNotFound, domain)
		}

		targets = append(targets, rekeyTarget{
			domain:  domain,
			keyType: keyTypeOf(cert.PrivateKey),
		})
	}

	return targets, nil
}

// keyTypeOf returns the key type of a PEM-encoded private key for logging, or "unknown" if it can't be determined
func keyTypeOf(keyPEM []byte) string {
	kt, err := certmanager.PrivateKeyType(keyPEM)
	if err != nil {
		return "unknown"
	}
	return string(kt)
}
