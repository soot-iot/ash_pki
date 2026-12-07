# Changelog

All notable changes to `ash_pki` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to semantic versioning.

## [Unreleased]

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
  implementations and a `KMS` placeholder.
- `AshPki.Certificate.Bulk` for importing pre-provisioned device
  certificates from a CSV manifest or PEM bundle.
- Mix tasks `ash_pki.init`, `ash_pki.gen.cert` and `ash_pki.import_certs`
  for bootstrap, one-off cert issuance and bulk import.
