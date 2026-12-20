---
title: "Key Types and Rotation"
nav_title: "Key Types and Rotation"
weight: 55
---

le-cert-server generates two kinds of private keys:

- The **ACME account key**, which identifies your Let's Encrypt account and signs every request to Let's Encrypt
- A **certificate key** for each certificate it requests, which is returned to clients with the certificate

## Key types

The account key is only used to sign requests to Let's Encrypt, and it's never seen by the clients that connect to your services. New account keys are always created with ECDSA P-384.

Certificate keys default to ECDSA P-384 too. Set their type in the `letsEncrypt` section of the configuration:

```yaml
letsEncrypt:
  # Key type for certificate private keys: "ec384" (default), "rsa3072" or "rsa2048"
  keyType: "ec384"
```

Use an RSA key type only if some clients that connect to your services can't use ECDSA certificates. In that case, prefer `rsa3072` and fall back to `rsa2048` only as last resort for client compatibility.

With regards to existing keys:

- When `keyType` changes, a stored certificate whose key has a different type gets a new key of the configured type at its next renewal. A certificate whose key already has the configured type keeps it when renewed.
- An existing account key, including a P-256 key created by an earlier version, stays the same until you roll it over with the `rollover-account-key` command.

To replace existing keys right away, use the commands below.

## Replacing existing keys

The commands below use the same config file and database as the server. They can run while the server is running.

A relative `database.path` in the config file (the default) is resolved from the current folder, so run the commands from the server's working directory or set `database.path` to an absolute path.

With Docker, run them inside the server's container so they use its config and database, for example:

```bash
docker exec le-cert-server /bin/le-cert-server rekey --outdated --dry-run
```

With the [systemd service](./installation.md#systemd-service), run them as the service's user, from its working directory:

```bash
cd /var/lib/le-cert-server
sudo -u le-cert-server env LECERTSERVER_CONFIG=/etc/le-cert-server/config.yaml /usr/local/bin/le-cert-server rekey --outdated --dry-run
```

### Roll over the account key

```bash
le-cert-server rollover-account-key
```

This replaces the account key with a new P-384 key, using the ACME key change flow. The Let's Encrypt account stays the same.

Previous versions of le-cert server used P-256 keys as account keys. Until the account key is rolled over, the server logs a warning every time it uses an account key that isn't P-384.

### Reissue certificates with new keys

List the stored certificates whose key isn't of the type set in `letsEncrypt.keyType`:

```bash
le-cert-server rekey --outdated --dry-run
```

Then reissue them:

```bash
le-cert-server rekey --outdated
```

Each certificate is reissued with a new key, even if it's still valid. If some fail, the command reports them and exits with an error. Running it again retries only the certificates that still have the old key type.

To reissue specific certificates regardless of their key type, for example if a key may have been exposed, name the domains (flags go before the domains):

```bash
le-cert-server rekey example.com www.example.com
```

Each reissued certificate counts against the [Let's Encrypt rate limits](https://letsencrypt.org/docs/rate-limits/), including 50 certificates per registered domain every 7 days. If you have many certificates under the same registered domain, reissue them over several days by naming domains instead of using `--outdated`.

Note that old certificates are not revoked, so clients that still use them keep working until they fetch the new ones.

### Distributing the new certificates

Clients receive the reissued certificate and its new key the next time they request the certificate from the API. A client that refreshes on a schedule (like the cron job in the [Traefik quickstart](./quickstart-traefik.md)) picks it up at its next run. You can also run the client's refresh script by hand.

If le-cert-server serves its own API with a Let's Encrypt certificate (`server.tls.letsEncryptDomain`), renewed or reissued certificate are picked up automatically within a minute, without a restart.

### Checking the certificates that clients serve

After clients have refreshed, check the key type of the certificate each service actually serves:

```bash
openssl s_client -connect myapp.example.com:443 -servername myapp.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep -E "Public Key Algorithm|Public-Key:|ASN1 OID"
```

- A P-384 certificate shows `Public-Key: (384 bit)` and `ASN1 OID: secp384r1`
- A P-256 one shows `(256 bit)` and `prime256v1`
- An RSA certificate shows `rsaEncryption` and its size, such as `(3072 bit)` or `(2048 bit)`.

## Testing key rotation against Let's Encrypt staging

Run the whole process against the Let's Encrypt staging environment before production. Use a **separate database** for staging, such as a copy of the production database: le-cert-server stores one account key per email address, whether `letsEncrypt.staging` is set or not, so rolling over the key in the production database while staging is enabled would replace the key that production uses.

1. Copy the production database, and create a configuration that sets `letsEncrypt.staging: true` and points `database.path` at the copy.
2. Run `le-cert-server rekey --outdated`, or `le-cert-server rekey <domain>` if no certificate is outdated. Besides reissuing certificates, this registers the account on the staging environment, which the rollover needs.
3. Run `le-cert-server rollover-account-key --allow-other-ca`. The flag is needed because the copied account key belongs to production: it lets the command roll the key over on staging, and records the copy's key as a staging key. Never use the flag on the production database.
4. Run `le-cert-server rekey <domain>` for one domain, to confirm that certificates can be issued with the new account key.
5. To test renewals, temporarily set `letsEncrypt.renewalDays: 100`, longer than the certificates' lifetime, and start the server: it renews every stored certificate at startup, keeping the P-384 keys. Restore the setting afterwards, because while it's set every API request reissues the certificate.
6. If the server uses `server.tls.letsEncryptDomain`, reissue that domain while the server runs, and check with `openssl s_client` that the server serves the new certificate within a minute.
7. Point a test client at the staging server and confirm it receives the new certificates.

> Staging certificates aren't trusted by browsers or operating systems, so don't let production clients fetch from the staging server.

## Tailscale listener

When the server uses the `tsnet` listener, the HTTPS certificate for the API is requested and renewed by Tailscale, not by le-cert-server. The settings on this page don't apply to it.

Certificates that le-cert-server issues for your clients are not affected.
