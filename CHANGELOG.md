# Changelog

All notable changes to `ash_pki` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to semantic versioning.

## [Unreleased]

### Security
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

### Changed (breaking)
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
