package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/challenge"
	yaml "sigs.k8s.io/yaml/goyaml.v3"
)

// Config represents the application configuration
type Config struct {
	// Server configuration
	Server ConfigServer `yaml:"server"`

	// Let's Encrypt configuration
	LetsEncrypt ConfigLetsEncrypt `yaml:"letsEncrypt"`

	// Database configuration
	Database ConfigDatabase `yaml:"database"`

	// Auth configuration
	// You must configure exactly one auth method (jwt or psk)
	Auth ConfigAuth `yaml:"auth"`

	// Logs contains configuration for logging
	Logs ConfigLogs `yaml:"logs"`

	// Dev is meant for development only; it's undocumented
	Dev ConfigDev `yaml:"-"`

	// Internal keys
	internal internal `yaml:"-"`
}

// ConfigLogs represents logging configuration
type ConfigLogs struct {
	// Controls log level and verbosity. Supported values: `debug`, `info` (default), `warn`, `error`.
	// +default "info"
	Level string `yaml:"level"`

	// If true, calls to the healthcheck endpoint (`/healthz`) are not included in the logs.
	// +default true
	OmitHealthChecks bool `yaml:"omitHealthChecks"`

	// If true, emits logs formatted as JSON, otherwise uses a text-based structured log format.
	// Defaults to false if a TTY is attached (e.g. when running the binary directly in the terminal or in development); true otherwise.
	JSON bool `yaml:"json"`
}

// ConfigServer represents server configuration
type ConfigServer struct {
	// Listener type for the API server.
	// Supported values: "tcp" (default) and "tsnet".
	// When set to "tsnet", the server listens on a Tailscale netstack and always serves HTTPS using Tailscale-provided certificates.
	// +default "tcp"
	Listener string `yaml:"listener"`

	// Address to bind the API server to
	// Set to "0.0.0.0" for listening on all interfaces
	// This is ignored when using "tsnet" as listener
	// +default "127.0.0.1"
	Bind string `yaml:"bind"`

	// Port for the API server to listen on
	// +default 7701 ("tcp" listner) or 443 ("tsnet" listener)
	Port int `yaml:"port"`

	// TLS configuration, used when listener is set to "tcp".
	TLS ConfigServerTLS `yaml:"tls"`

	// TSNet configuration, used when listener is set to "tsnet".
	TSNet ConfigServerTSNet `yaml:"tsnet"`
}

// ConfigServerTLS holds TLS configuration for TCP listener
type ConfigServerTLS struct {
	// If set, fetch the server certificate from Let's Encrypt for the given domain
	LetsEncryptDomain string `yaml:"letsEncryptDomain"`

	// Path where to load TLS certificates from, when not using Let's Encrypt.
	// Within the folder, the files must be named `tls-cert.pem` and `tls-key.pem`. The application watches for changes in this folder and automatically reloads the TLS certificates when they're updated.
	// If empty, certificates are loaded from the same folder where the loaded `config.yaml` is located.
	// +default the same folder as the `config.yaml` file
	Path string `yaml:"path"`

	// Full, PEM-encoded TLS certificate, when not using Let's Encrypt.
	// Using `certPEM` and `keyPEM` is an alternative method of passing TLS certificates than using `path`.
	CertPEM string `yaml:"certPEM"` //nolint:tagliatelle

	// Full, PEM-encoded TLS key, when not using Let's Encrypt.
	// Using `certPEM` and `keyPEM` is an alternative method of passing TLS certificates than using `path`.
	KeyPEM string `yaml:"keyPEM"` //nolint:tagliatelle
}

// ConfigServerTSNet holds tsnet configuration
type ConfigServerTSNet struct {
	// Hostname to use for the tsnet node.
	Hostname string `yaml:"hostname"`

	// AuthKey can be used to authenticate the tsnet node automatically.
	// If empty, tsnet will rely on existing state in the database.
	AuthKey string `yaml:"authKey"`

	// Directory where tsnet stores its state.
	// If empty, defaults to a folder next to the loaded config file.
	StateDir string `yaml:"stateDir"`

	// If true, the tsnet node is ephemeral (not persisted in the tailnet).
	// +default false
	Ephemeral bool `yaml:"ephemeral"`
}

// ConfigLetsEncrypt holds Let's Encrypt configuration
type ConfigLetsEncrypt struct {
	// Email address for Let's Encrypt registration
	// +required
	Email string `yaml:"email"`

	// Use staging Let's Encrypt environment
	// Set to true for testing
	// +default false
	Staging bool `yaml:"staging"`

	// DNS provider for DNS-01 challenge
	// All DNS providers supported by lego can be used here
	// See full list: https://go-acme.github.io/lego/dns/
	// Examples: "cloudflare", "route53", "digitalocean", "azure", "ns1", etc.
	// +required
	DNSProvider string `yaml:"dnsProvider"`

	// DNS provider credentials, validated against the selected `dnsProvider`
	// Keys can be the normalized names (e.g. `dnsAPIToken`) or the raw lego environment-variable names (e.g. `CF_DNS_API_TOKEN`) and documented aliases
	// Unknown keys are rejected
	// Credentials are passed to the provider using strong types and are not read from the process environment, except for a few providers whose cloud SDK loads its own credentials (see the per-provider pages)
	// See the per-provider pages for the accepted keys: https://le-cert-server.italypaleale.me/dns-providers
	// +default see the per-provider docs at https://go-acme.github.io/lego/dns/
	DNSCredentials yaml.Node `yaml:"dnsCredentials"`

	// Certificate renewal threshold in days
	// +default 30
	RenewalDays int `yaml:"renewalDays"`

	// Key type for newly generated certificate private keys
	// Supported values: "ec384" (ECDSA P-384), "rsa3072" (RSA 3072-bit) and "rsa2048" (RSA 2048-bit)
	// A stored certificate whose key has a different type gets a new key at its next renewal or right away with the `rekey` command
	// +default "ec384"
	KeyType string `yaml:"keyType"`
}

// ConfigDatabase holds database configuration
type ConfigDatabase struct {
	// Path to SQLite database file or connection string
	// +default "le-cert-server.db" in the current directory
	Path string `yaml:"path"`
}

// ConfigAuth holds auth configuration
type ConfigAuth struct {
	// Auth method to use
	// Allowed values: "jwt", "psk", "tsnet"
	// +required
	Method string `yaml:"method"`

	// OAuth2/OIDC (JWT) Authentication (recommended for multi-user environments)
	JWT ConfigAuthJWT `yaml:"jwt,omitempty"`

	// PSK (Pre-Shared Key) authentication configuration
	PSK ConfigAuthPSK `yaml:"psk,omitempty"`

	// Tailscale Identity authentication (only available when using tsnet listener)
	// In the Tailscale ACL editor, you must grant nodes the app capability `"italypaleale.me/le-cert-server"` with the list of allowed domains. For example:
	//    {
	//        "grants": [
	//            {
	//                "src": ["*"],
	//                "dst": ["le-cert-server"],
	//                "app": {
	//                    "italypaleale.me/le-cert-server": [
	//                        { "domains": ["example.com"] },
	//                        { "domains": ["*.example2.com"] }
	//                    ]
	//                }
	//            }
	//        ]
	//    }
	TSNet ConfigAuthTSNet `yaml:"tsnet,omitempty"`
}

// ConfigAuthJWT holds JWT/OAuth2 authentication configuration
type ConfigAuthJWT struct {
	// OAuth2 issuer URL for token validation (OIDC discovery endpoint)
	// Examples:
	//   - Google: "https://accounts.google.com"
	//   - Microsoft Entra ID: "https://login.microsoftonline.com/{tenant}/v2.0"
	//   - Auth0: "https://your-tenant.auth0.com"
	//   - Keycloak: "https://keycloak.example.com/realms/your-realm"
	// +required
	IssuerURL string `yaml:"issuerUrl"`

	// Expected audience (client ID) for token validation
	// This should match the client ID from your OAuth2 provider
	// +required
	Audience string `yaml:"audience"`

	// Required scopes that tokens must have (optional)
	RequiredScopes []string `yaml:"requiredScopes,omitempty"`

	// Optional name of a claim containing the list of allowed domains
	// If this is not set, authenticated users can request certificates for all domains
	// The claim's value can be an array (e.g. `"domains":["example.com","*.example2.com"]`) or a string with comma-separated values (e.g. "domains":"example.com,*.example2.com")
	DomainsClaim string `yaml:"domainsClaim"`
}

// ConfigAuthPSK holds pre-shared key authentication configuration
type ConfigAuthPSK struct {
	// Pre-Shared Key Authentication (simpler setup, good for internal services)
	// Must be at least 16 characters
	// Generate with: `openssl rand -base64 32`
	Key string `yaml:"key"`
}

// ConfigAuthTSNet holds Tailscale identity authentication configuration
type ConfigAuthTSNet struct{}

// ConfigDev includes options using during development only
type ConfigDev struct{}

// Internal properties
type internal struct {
	instanceID        string
	configFileLoaded  string            // Path to the config file that was loaded
	dnsProviderConfig dnsProviderConfig // Resolved, strongly-typed DNS provider credentials
}

// String implements fmt.Stringer and prints out the config for debugging
func (c *Config) String() string {
	//nolint:errchkjson,musttag
	enc, _ := json.Marshal(c)
	return string(enc)
}

// GetLoadedConfigPath returns the path to the config file that was loaded
func (c *Config) GetLoadedConfigPath() string {
	return c.internal.configFileLoaded
}

// SetLoadedConfigPath sets the path to the config file that was loaded
func (c *Config) SetLoadedConfigPath(filePath string) {
	c.internal.configFileLoaded = filePath
}

// GetInstanceID returns the instance ID.
func (c *Config) GetInstanceID() string {
	return c.internal.instanceID
}

// NewDNSProvider builds the lego DNS challenge provider from the resolved, strongly-typed credentials
// Credentials are passed to lego using strong types and are never written to the process environment
func (c *Config) NewDNSProvider() (challenge.Provider, error) {
	if c.internal.dnsProviderConfig == nil {
		return nil, errors.New("DNS provider has not been resolved; Validate must be called first")
	}

	//nolint:wrapcheck
	return c.internal.dnsProviderConfig.newProvider()
}

// resolveDNSProvider validates the configured DNS provider and decodes its credentials
// The credentials node is decoded after load because the provider must be known first
func (c *Config) resolveDNSProvider(logger *slog.Logger) error {
	// Providers that lego has renamed are accepted under their old code and rewritten to the current one
	// The replacement takes the same credential keys, so nothing else in the configuration needs to change
	current, renamed := currentDNSProviderCode(c.LetsEncrypt.DNSProvider)
	if renamed {
		logger.Warn("Configuration option 'letsEncrypt.dnsProvider' uses a DNS provider code that lego has renamed; update the configuration to the current code",
			slog.String("configured", c.LetsEncrypt.DNSProvider),
			slog.String("renamedTo", current),
		)
		c.LetsEncrypt.DNSProvider = current
	}

	pc, ok := newDNSProviderConfig(c.LetsEncrypt.DNSProvider)
	if !ok {
		return fmt.Errorf("configuration option 'letsEncrypt.dnsProvider' has an unknown value '%s'; see https://go-acme.github.io/lego/dns/ for the list of supported providers", c.LetsEncrypt.DNSProvider)
	}

	node := c.LetsEncrypt.DNSCredentials
	if node.Kind == yaml.MappingNode && len(node.Content) > 0 {
		err := node.Decode(pc)
		if err != nil {
			return fmt.Errorf("failed to decode configuration option 'letsEncrypt.dnsCredentials': %w", err)
		}
	}

	c.internal.dnsProviderConfig = pc
	return nil
}

// Validate the configuration and performs some sanitization
func (c *Config) Validate(logger *slog.Logger) error {
	if c.Server.Port < 0 {
		return errors.New("configuration option 'server.port' must not be negative")
	}
	if c.LetsEncrypt.Email == "" {
		return errors.New("configuration option 'letsEncrypt.email' is required")
	}
	if c.LetsEncrypt.DNSProvider == "" {
		return errors.New("configuration option 'letsEncrypt.dnsProvider' is required")
	}

	// Resolve the DNS provider
	err := c.resolveDNSProvider(logger)
	if err != nil {
		return err
	}

	// Validate the certificate key type
	c.LetsEncrypt.KeyType, err = normalizeKeyType(c.LetsEncrypt.KeyType)
	if err != nil {
		return fmt.Errorf("configuration option 'letsEncrypt.keyType' is not valid: %w", err)
	}

	c.Server.Listener = strings.ToLower(c.Server.Listener)
	switch c.Server.Listener {
	case "tcp":
		if c.Server.Port == 0 {
			// In tcp mode, the default port is 7401
			c.Server.Port = 7401
		}
		if c.Server.Bind == "" {
			return errors.New("configuration option 'server.bind' is required")
		}

	case "tsnet":
		if c.Server.Port == 0 {
			// In tsnet mode, the default port is 443
			c.Server.Port = 443
		}
		// In tsnet mode, the API server uses HTTPS with Tailscale-provided certificates.
		// We intentionally do not require server.bind nor server-side Let's Encrypt configuration.

	default:
		return errors.New("configuration option 'server.listener' must be one of 'tcp' or 'tsnet'")
	}

	// Validate auth configuration based on type
	c.Auth.Method = strings.ToLower(c.Auth.Method)
	switch c.Auth.Method {
	case "jwt":
		if c.Auth.JWT.IssuerURL == "" {
			return errors.New("configuration option 'auth.jwt.issuerURL' is required when using JWT authentication")
		}
		if c.Auth.JWT.Audience == "" {
			return errors.New("configuration option 'auth.jwt.audience' is required when using JWT authentication")
		}
	case "psk":
		if c.Auth.PSK.Key == "" {
			return errors.New("configuration option 'auth.psk.key' is required when using PSK authentication")
		}
		if len(c.Auth.PSK.Key) < 16 {
			return errors.New("configuration option 'auth.psk.key' must be at least 16 characters long")
		}
	case "tsnet":
		// TSNet auth can only be used with tsnet listener
		if c.Server.Listener != "tsnet" {
			return errors.New("configuration option 'auth.tsnet' can only be used when 'server.listener' is set to 'tsnet'")
		}
	default:
		return errors.New("configuration 'auth.method' is empty or not valid; supported values: 'jwt', 'psk', 'tsnet'")
	}

	return nil
}

// normalizeKeyType lowercases a configured key type, applies the default, and checks that it is supported
func normalizeKeyType(val string) (string, error) {
	// Do not offer P-256 and RSA-4096
	// Let's Encrypt does not issue ML-DSA certificates at present, so exclude it even though lego and Go support it
	val = strings.ToLower(strings.TrimSpace(val))
	switch val {
	case "":
		return "ec384", nil
	case "ec384", "rsa3072", "rsa2048":
		return val, nil
	default:
		return "", fmt.Errorf("unsupported key type '%s'; supported values: '%s', '%s', '%s'", val, "ec384", "rsa3072", "rsa2048")
	}
}

// lookupKeyType returns the lego key type for a configured value, falling back to the default for an empty or unknown value
// Unknown values are rejected by Validate, so the fallback only applies to configurations that were not validated
func lookupKeyType(val string) certcrypto.KeyType {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "ec384":
		return certcrypto.EC384
	case "rsa3072":
		return certcrypto.RSA3072
	case "rsa2048":
		return certcrypto.RSA2048
	default:
		return certcrypto.EC384
	}
}

// GetCertificateKeyType returns the key type for newly generated certificate private keys
func (c *Config) GetCertificateKeyType() certcrypto.KeyType {
	return lookupKeyType(c.LetsEncrypt.KeyType)
}

func (c *Config) GetTSNetStateDir() string {
	stateDir := c.Server.TSNet.StateDir
	if stateDir == "" {
		loaded := c.GetLoadedConfigPath()
		if loaded != "" {
			stateDir = filepath.Join(filepath.Dir(loaded), "tsnet")
		}
	}

	return stateDir
}
