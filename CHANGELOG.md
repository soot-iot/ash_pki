# Changelog

All notable changes to `ash_pki` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to semantic versioning.

## [Unreleased]

### Changed
- The primary `:read` action of `Certificate` supports offset pagination
  (countable, not required): a caller that passes `page:` gets a
  page and can ask for the count, everyone else gets every row as
  before. A table over the resource (`soot_admin`) now reads one page
  instead of the whole fleet.

### Dependencies
- `ash ~> 3.40` (3.40.1 fixes CVE-2026-118894 and CVE-2026-141127, which
  affect 3.39). The installer adds `ash_postgres ~> 2.16`. The generated-app
  CI job runs on Postgres 19.

### Security
- `mix ash_pki.init` writes a `.gitignore` into `--out` that ignores the
  whole directory, and `mix ash_pki.gen.cert` one that ignores
  `*.key.pem`, unless the directory has a `.gitignore` already
  (`AshPki.OutputDir`). `priv/pki` in a project holds the server key
  (and, with ETS-backed resources, the CA keys in `ash_pki.json`) and
  was picked up by `git add .`. A project that already has the
  directory gets the file by running `mix ash_pki.init` again.

### Fixed
- `mix ash_pki.init` can be run again. A CA named `root` or
  `intermediate` that exists is reused and its PEM files rewritten, and
  the server cert and key in `--out` are kept. A run that stopped
  after the root CA used to leave a project where every later run
  failed with a `MatchError` on "has already been taken". Failures are
  reported as a message, not a `MatchError`.

### Security
- `Certificate.issue` takes a `:subject` argument that replaces the
  subject the CSR asks for (`KeyStrategy.sign_csr/4` option `:subject`,
  honoured by the `:software` and `:pkcs11` strategies). Without it the
  CSR's subject is used as before, so the name in such a certificate is
  chosen by whoever wrote the CSR. Issuers whose certificates' names are
  read as identity must pass `:subject`.
- mTLS trust is no longer loose. `AshPki.Plug.MTLS` used to treat every
  active CA, intermediates included, as a trust anchor and validated the
  client certificate against each of them directly, so the chain above
  an intermediate (its own expiry, its root being retired) was never
  looked at, and a server-only certificate was accepted as a client
  certificate. Now only active root CAs and explicitly pinned
  certificates anchor trust; intermediates are used to build the path
  and are validated on it; the leaf must be usable for client
  authentication; rotated or revoked CAs break the chain. See "mTLS and
  the trust model" in the README.
- Header mode (certificate forwarded by a TLS-terminating proxy) was
  enabled by a single option and then believed the header from any
  client. It now requires `trusted_proxies` and only honours the header
  on connections from those addresses.

- The CA key descriptor (the private key of a `:software` CA) is no
  longer handed to every actor that may read CA rows. A field policy on
  `AshPki.CertificateAuthority` and on the installer-generated resource
  shows it to the `:issuer` and `:crl_publisher` system actors only, the
  two that sign; `:trust_loader` and the `:admin` role get
  `%Ash.ForbiddenField{}`.

### Fixed
- `mix ash_pki.gen.cert` wrote `<name>.cert.pem` without a trailing
  newline, so `cat <name>.cert.pem intermediate_ca.pem` put two PEM
  blocks on one line and brokers such as Mosquitto rejected the bundle.
  Every PEM file `mix ash_pki.gen.cert` and `mix ash_pki.init` write
  (certificates, chains, CSRs, keys) now ends with exactly one newline.
- `mix ash_pki.install` run again after a generated resource was
  deleted generates it again, and queued a second
  `ash.codegen install_ash_pki`: two migrations of one name, which Ecto
  refuses to run. The name now gets a numeric suffix
  (`install_ash_pki_2`, `_3`, ...) when a migration carrying it exists
  in `priv/<repo>/migrations`.
- `mix ash_pki.init` glued PEM blocks together as they were stored. Read
  back from Postgres a PEM has no trailing newline, so `server_chain.pem`
  and `trust_bundle.pem` had `-----END CERTIFICATE-----` and
  `-----BEGIN CERTIFICATE-----` on one line and TLS libraries read only
  the first certificate. Bundles are now built with
  `AshPki.PKI.join_pems/1`, which ends every block with exactly one
  newline.
- `AshPki.Plug.MTLS` defaulted `:certificate` to the library's
  ETS-backed `AshPki.Certificate` instead of the resource registered
  under `config :ash_pki`, so a pipeline without the explicit option
  rejected every device of an installed application. The default is now
  `AshPki.certificate/0`, looked up per request. The same wrong default
  is fixed in `AshPki.TrustStore` (`:certificate_authority`),
  `AshPki.Persistence` and `AshPki.Certificate.Bulk`.
- `mix ash_pki.install` on an application that had nothing but
  `:ash_pki` produced code that did not compile: it now brings in
  `:ash_postgres` (also when run directly rather than through
  `mix igniter.install`), sets `config :ash,
  default_string_length_count: :codepoints` unless set, and adds
  `:simple_sat` unless a SAT solver is already a dependency.
  `priv/pki/.gitkeep` was announced but never written.
- `mix ash_pki.install` names the migration it generates
  `install_ash_pki` and removes the `ash.codegen initialize` that the
  composed `ash_postgres.install` queues on every run. Two installers
  run one after the other each produced a migration called
  `initialize`, which Ecto refuses to run. One codegen with one name is
  queued: `install_ash_pki` when this installer generated resources
  (replacing names queued by installers composed before it), otherwise
  whatever was queued. `soot_core` and `soot_telemetry` follow the same
  rule, so a composed install yields one migration named after the
  outermost installer that generated something, not an `_and_` chain.
- `:simple_sat` is a regular dependency: the library's resources have
  policies, and without a SAT solver every authorized call raised.

### Changed (breaking)
- `mix ash_pki.install` generates an `<App>.Pki` domain that lists the
  four generated resources, points the resources at it and registers it
  (instead of `AshPki.Domain`) in `:ash_domains`. Before, the generated
  resources named `AshPki.Domain` without being listed in it, which
  compiles but hides them from `mix ash.codegen`: an installed
  application got no migrations and therefore no tables.
- `mix ash_pki.install` no longer has an `--example` flag (it did
  nothing).
- `AshPki.EnrollmentToken` and the generated `EnrollmentToken` resource
  now have an authorizer and policies like the other three: admins and
  the new `AshPki.Actors.system(:enroller)` actor only.
- `EnrollmentToken.consume` fails (stale record) for a token that is
  already used or expired; it used to stamp `used_at` unconditionally.
- The Credo check moved from `priv/credo/checks/no_authorize_false.ex`
  to the compiled module `AshPki.Credo.NoAuthorizeFalse`
  (`lib/ash_pki/credo/`); `credo` is now an optional dependency.
- `AshPki.Plug.MTLS` option `header_mode: {:enabled, header}` raises;
  use `header_mode: {:enabled, header, trusted_proxies: [...]}`.
  Unknown options raise. The 403 body's `reason` is a short code
  (`"unknown_issuer"`, `"certificate_revoked"`, ...) instead of an
  inspected term.
- `AshPki.TrustStore.trust_anchors/1` returns active *root* CAs plus
  pinned roots (it used to include intermediates). New:
  `intermediates/1`, `verify_peer/2`.
- `AshPki.PKI.verify/3,4` builds the path itself from unordered
  intermediates, takes `purpose:`, and returns specific errors
  (`:unknown_issuer`, `{:bad_cert, reason}`, ...) instead of
  `:path_validation_failed`.
- `CertificateAuthority` gains a `revoked_at` attribute and the
  `register` and `revoke` actions (new column for generated apps).
- `create_intermediate` and `import_certificate` refuse a parent/issuer
  that is not active; `create_intermediate` refuses a parent whose path
  length constraint is exhausted.
- `AshPki.KeyStrategy` has a new required callback `csr/3`.

### Added
- `AshPki.Plug.CRL` serves the current CRL of each CA, and with
  `config :ash_pki, crl_base_url:` set, issued certificates carry a CRL
  distribution point. A parent's CRL lists its revoked subordinate CAs.
- `AshPki.certificate/0` and `AshPki.revocation_list/0` follow the
  configured CA's `pki` block when their own config key is unset.
- `test/integration/generated_app.sh`: installer, migrations and mix
  tasks in a generated application on Postgres (run in CI).
- `CertificateAuthority.register`: create a CA on a key that was
  provisioned elsewhere, either a PKCS#11 token key (`:pkcs11`), a CA
  known only by its certificate (`:imported`), or an existing software
  key.
- The `:pkcs11` strategy now works and is tested against SoftHSM2. It
  could not sign anything on current OTP: it passed an engine key map to
  `:public_key.sign/3`, which OTP no longer accepts, and loaded the
  engine with the wrong arguments.

### Removed
- `AshPki.KeyStrategy.KMS` and the `:kms` value of `key_strategy`. It
  was a placeholder whose every callback returned
  `{:error, :not_implemented}`.

### Changed
- Toolchain is now Elixir 1.20.5 / OTP 29.1.3 (`.tool-versions`, CI);
  `mix.exs` requires Elixir `~> 1.18`.
- Dependency floors raised: `ash ~> 3.39`, `plug ~> 1.20`,
  `igniter ~> 0.9`, `sobelow ~> 0.19`, `usage_rules ~> 1.3`,
  `ex_doc ~> 0.40`. Ash 3.39 requires the host application to set
  `config :ash, default_string_length_count: :codepoints` (or `:mixed`).
- `mix ash_pki.init`, `mix ash_pki.gen.cert` and
  `mix ash_pki.import_certs` now operate on the resources registered
  under `config :ash_pki` (`AshPki.certificate_authority/0`,
  `AshPki.certificate/0`) instead of always using the ETS-backed library
  defaults, so they work in an application set up by
  `mix ash_pki.install`. The `ash_pki.json` manifest is only written and
  read when the CA resource is ETS-backed.
- `mix ash_pki.import_certs` reloads the CA manifest for ETS-backed
  resources (`--pki-dir`, default `priv/pki`) and raises a readable
  error when the issuer is unknown.

### Fixed
- `mix ash.codegen` crashed on consumer-owned `Certificate` and
  `RevocationList` resources (`nil is not a Spark DSL module`): the
  injected `belongs_to` relationships had no `source`.
- CRL sequence numbers were allocated read-then-write; concurrent
  `publish` calls for one CA are now serialised.
- The `NoAuthorizeFalse` Credo check honours a
  `# authorize-bypass: <reason>` comment on the line above, as its own
  documentation showed.
- `AshPki.Persistence.load!/2` is idempotent again; with current Ash it
  raised "id: has already been taken" when the CAs were already loaded.
- `mix ash_pki.import_certs --csv` without `--default-vendor` stored a
  `nil` vendor instead of `"custom"`.

### Removed
- `mix ash_pki.install` no longer writes `config :ash_pki, key_strategy:
  :software`. Nothing read it; the key strategy is a per-CA attribute.
- The empty `AshPki.Application` supervisor.

### Added
- `mix ash_pki.install` now generates AshPostgres-backed consumer
  resource modules for all four ash_pki resources
  (`CertificateAuthority`, `Certificate`, `RevocationList`,
  `EnrollmentToken`) under `lib/<app>/` and registers them in
  `config/config.exs` under `:ash_pki, <key>:`. The installer composes
  `ash_postgres.install` to wire the consumer's Repo and the
  `:ash_postgres` dep. The library's own concrete defaults stay on
  `Ash.DataLayer.Ets` for the ash_pki test suite; consumer projects
  always boot against AshPostgres, which is mandatory in the soot
  stack.

## v0.1.0 (unreleased)

Initial release. Phase 1 deliverable.

### Resources

- `AshPki.CertificateAuthority` — root and intermediate CA generation,
  rotation, lookup by name.
- `AshPki.Certificate` — `issue` (sign a CSR), `import_certificate`
  (pre-provisioned device cert), `revoke`, lookups by fingerprint and
  by `(issuer_id, serial)`.
- `AshPki.RevocationList` — sequenced CRLs per CA with current/superseded
  status.
- `AshPki.EnrollmentToken` — hashed-at-rest bootstrap credential.
  Plaintext is returned on the result of `mint/3` via Ash resource
  metadata and is the only point at which it is recoverable.

### Surfaces

- `AshPki.Plug.MTLS` — terminate mTLS in front of an Ash app, populate
  `conn.assigns.ash_pki_actor` with a verified peer struct.
- `AshPki.KeyStrategy` behavior with `Software`, `Imported` and `PKCS11`
  implementations.
- `AshPki.Certificate.Bulk` for importing pre-provisioned device
  certificates from a CSV manifest or PEM bundle.
- Mix tasks `ash_pki.init`, `ash_pki.gen.cert` and `ash_pki.import_certs`
  for bootstrap, one-off cert issuance and bulk import.
