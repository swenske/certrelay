# certrelay

certrelay obtains certificates from an ACME CA (Let's Encrypt) with DNS-01
challenges, pushes them over SSH to the hosts that use them, and checks that
each service actually serves the new certificate. A small web UI shows where
every certificate stands and lets you renew, push, inspect a target and edit
the configuration.

It exists for the certificates a reverse proxy cannot renew for you: the ones
your LAN reaches directly through split-horizon DNS (GitLab and its registry,
Grafana behind traefik, Plex), where a wildcard used to be renewed and copied
by hand every three months.

## What it does

- **Obtains** certificates with [lego](https://github.com/go-acme/lego) over
  DNS-01 (Gandi LiveDNS with a personal access token), wildcard included.
- **Renews** in the CA's renewal window ([ARI, RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html)),
  or a third of the lifetime before expiry, with back-off after a failure. It is
  ready for shorter certificate lifetimes.
- **Pushes** each certificate to its targets over SSH, with **pinned host keys**.
  On the target, a **forced command** installs it where the target's own
  root-owned configuration says, and reloads the service. If the reload fails,
  the previous files come back.
- **Verifies** after each push that every configured TLS endpoint serves the
  new serial, mail servers included (`starttls: smtp`). On every cycle it **repairs drift**, for example a service
  restored from a backup that serves an old file.
- **Tells**: ntfy on failures (and successes if you want), an Uptime Kuma push
  monitor that goes down when something is wrong or certrelay stops,
  Prometheus metrics, and a history of every action.
- **Web UI**: server-rendered, CSRF-protected actions, and a configuration
  editor that validates before saving and keeps the previous versions.
  Sign-in with **local accounts** (password, then an authenticator app or a
  security key, recovery codes) and/or **OpenID Connect** (PKCE): keep a
  local account as the way in when the identity provider is down. The only
  script is the security keys' one, on the pages that use them.

## Security model

certrelay concentrates sensitive things: the DNS token, which can rewrite the
zone, the private keys, and SSH access to the targets. The design keeps each
one as narrow as it can:

| Concern | How certrelay handles it |
|---|---|
| Man in the middle on SSH | Every target has a pinned `host_key`; a different key fails the push. Scanning a key in the UI only proposes it: you compare the fingerprint and pin it yourself. |
| A compromised certrelay | It can only run `certrelay receive` on a target: `authorized_keys` forces the command, `restrict` removes forwarding and PTY, `from=` limits the source, and sudoers allows that one command. |
| What the receiver accepts | Only names listed in its root-owned `receiver.yaml`, only a chain that verifies against the system roots, only a key that matches, only a certificate valid long enough. The receiver config, not the server, decides paths, owners, modes and the reload command. |
| What the receiver writes | Regular files only (it refuses symlinks), written atomically, with dated backups. It refuses to leave a private key readable by others. A failed reload rolls back. |
| Secrets at rest | Never in the configuration nor in the UI: they are files (`token_file`, `private_key_file`, `client_secret_file`...), mounted read-only. Keys in the state directory are 0600. |
| The web UI | Local accounts (bcrypt password, then TOTP or a WebAuthn security key, MFA required by default, lockout after repeated failures) and/or OIDC with an allow-list of users or groups. With neither, certrelay refuses to listen anywhere but loopback (use an SSH tunnel). Strict CSP, signed cookies, CSRF tokens plus an origin check on every POST. |
| Supply chain | One static Go binary on a distroless base. Direct dependencies: lego (its core, not its 150 DNS providers), x/crypto, go-oidc, oauth2, go-webauthn, rsc.io/qr, go-pkcs12, yaml. |

See [docs/security.md](docs/security.md) for the details and what is
deliberately left out.

## Quick start

1. On the host that will run certrelay (Docker), next to
   [`deploy/docker-compose.yml`](deploy/docker-compose.yml):

   ```sh
   mkdir -p config secrets state
   docker run --rm -v "$PWD/secrets:/out" registry.sw-servers.net/swenske/certrelay keygen -out /out/ssh_key
   printf '%s' 'YOUR-GANDI-PAT' > secrets/gandi_pat
   sudo chown -R 65532:65532 secrets state config && sudo chmod 0400 secrets/*
   cp config.example.yaml config/config.yaml   # then edit it
   docker compose run --rm certrelay check-config
   docker compose up -d
   ```

2. On each target, install the receiver: the same binary, a `certrelay`
   user, the forced command and `/etc/certrelay/receiver.yaml`. The UI's
   **Add a target** page prints the exact lines, with certrelay's own public
   key, and [`deploy/receiver.example.yaml`](deploy/receiver.example.yaml)
   shows GitLab, traefik and Plex.

3. In the UI, open the target, **Scan the SSH host keys**, compare the
   fingerprint, **Pin this key**. **Ask what is installed** shows what the
   receiver sees.

4. Already have a certificate somewhere? **Import** it: certrelay distributes
   it now and renews it when it is due.

## Signing in

```yaml
auth:
  local: {enabled: true}        # mfa: required (default) or optional
  oidc: {...}                   # optional, next to local accounts or alone
```

Make the first account on the server; it prints a temporary password:

```sh
docker compose exec certrelay certrelay user add alice
```

At the first sign-in alice chooses her own password, then sets up a second
factor: an authenticator app (QR code), a security key (YubiKey, a passkey
of the device), or both, and gets ten single-use recovery codes. Security
keys need `public_url` (https, a host name: keys work for that name only).
Every change to a sign-in asks the current password; a password change or a
reset ends the account's other sessions.

Locked out (lost phone and recovery codes)? Another user resets the account
on the **Users** page, or, on the server:

```sh
docker compose exec certrelay certrelay user reset alice   # new temporary password, factors removed
```

If the identity provider is down, the scheduler goes on renewing and pushing:
only the UI needs a sign-in, and a local account still works.

## Command line

```
certrelay serve | check-config | cycle
certrelay renew NAME [-force]          certrelay deploy NAME [-target T] [-force]
certrelay import NAME -fullchain F|- [-key K] [-deploy]
certrelay status TARGET                certrelay scan HOST[:PORT]
certrelay pubkey                       certrelay keygen -out FILE
certrelay receive                      certrelay receiver-check
certrelay user list | add NAME | reset NAME | delete NAME
```

The CLI and the server share the state directory and a lock, so you can run
`docker exec certrelay certrelay deploy example.net` while the server runs.
`SIGHUP` reloads the configuration.

## Metrics

`GET /metrics` (no sign-in, no secret) exposes, among others:
`certrelay_certificate_not_after_seconds`, `certrelay_certificate_renew_at_seconds`,
`certrelay_certificate_renewal_failures`, `certrelay_target_up_to_date`,
`certrelay_endpoint_serves_current`, `certrelay_dns_token_expiry_seconds` and
`certrelay_last_cycle_ok`.

## Building

```sh
make test      # go test -race ./...
make build     # bin/certrelay, static
make image     # docker image
```

Releases follow the [conventional commits](https://www.conventionalcommits.org/)
of `main`: semantic-release tags `vX.Y.Z` and writes the GitLab release and
`CHANGELOG.md`. Tags `vX.Y.Z` publish `registry.sw-servers.net/swenske/certrelay:X.Y.Z`
(plus `X.Y`, `X` and `latest`).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
