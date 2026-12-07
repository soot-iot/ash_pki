# `ash_pki`

PKI primitives as an Ash extension: certificate authorities, certificates,
revocation lists, an enrollment-token resource, and an mTLS plug. The library
is independent of any particular application layer — it deals in CAs, certs,
keys, and trust stores.

## Installation

`ash_pki` is not published on Hex yet; depend on the repository:

```elixir
{:ash_pki, github: "soot-iot/ash_pki", branch: "main"}
```

or let the Igniter installer do the wiring (it composes
`ash_postgres.install`, generates the four Postgres-backed resources
described below under `lib/<app>/`, registers them under
`config :ash_pki`, and adds `AshPki.Domain` to your `:ash_domains`):

```sh
mix igniter.install ash_pki
```

Requires Elixir 1.18+ (developed and tested on Elixir 1.20 / OTP 29) and
Ash 3.39+. Ash requires the host application to choose how string length
is counted; if your app does not already set it, add:

```elixir
config :ash, default_string_length_count: :codepoints
```

## Resources you own

The four PKI primitives ship as `Ash.Resource` extensions. Apply them to
your own resource modules so you can mix in custom fields, per-tenant
scoping, policies, or a different data layer:

```elixir
defmodule MyApp.Certificate do
  use Ash.Resource,
    domain: MyApp.PKI,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPki.Resource.Certificate]

  postgres do
    table "certificates"
    repo MyApp.Repo
  end

  pki do
    certificate_authority MyApp.CertificateAuthority
  end

  attributes do
    attribute :tenant_id, :uuid, public?: true
    attribute :hardware_attestation, :map
  end
end

defmodule MyApp.CertificateAuthority do
  use Ash.Resource,
    domain: MyApp.PKI,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPki.Resource.CertificateAuthority]

  pki do
    certificate MyApp.Certificate
    revocation_list MyApp.RevocationList
  end
end

defmodule MyApp.RevocationList do
  use Ash.Resource,
    domain: MyApp.PKI,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPki.Resource.RevocationList]

  pki do
    certificate_authority MyApp.CertificateAuthority
    certificate MyApp.Certificate
  end
end
```

Each resource declares its siblings in a `pki do ... end` block.
Internal changes (`issue`, `import_certificate`, `publish` CRL) discover
their siblings through the generated `AshPki.Resource.*.Info` modules of
the resource being acted on, so no application config is involved in
resource actions and you can run multiple independent PKI hierarchies in
the same app (e.g. one per tenant) just by writing multiple sets of
resources.

Code that is not handed a resource module needs to know which set is
"the" PKI of the application: the `mix ash_pki.*` tasks and other
libraries that call `AshPki.certificate_authority/0`,
`AshPki.certificate/0`, `AshPki.revocation_list/0` or
`AshPki.enrollment_token/0`. Those helpers read `config :ash_pki` and
fall back to the library defaults:

```elixir
config :ash_pki,
  certificate_authority: MyApp.CertificateAuthority,
  certificate: MyApp.Certificate,
  revocation_list: MyApp.RevocationList,
  enrollment_token: MyApp.EnrollmentToken
```

The four extensions:

* `AshPki.Resource.CertificateAuthority` — root + intermediate CAs.
  Injects `create_root` / `create_intermediate` / `rotate` actions and
  `:issued_certificates` / `:revocation_lists` has_many relationships.
* `AshPki.Resource.Certificate` — leaf certs. Injects `issue` (sign a
  CSR), `import_certificate` (pre-provisioned device cert), `revoke`.
* `AshPki.Resource.RevocationList` — signed CRLs per CA with a sequence
  number and a current/superseded status.
* `AshPki.Resource.EnrollmentToken` — short-lived bootstrap credential,
  hashed at rest. (No siblings; no `pki` block needed.)

Anything you declare yourself (an attribute, an action, an identity, the
`:issuer` relationship) takes precedence — the extensions use
`add_new_*` builders that no-op when the entity already exists.

If you don't need any customization, the library also ships
zero-configuration defaults — `AshPki.Certificate`,
`AshPki.CertificateAuthority`, `AshPki.RevocationList`, and
`AshPki.EnrollmentToken` — backed by `Ash.DataLayer.Ets`. Every
extension's `pki` options default to those modules, so the defaults work
without anyone declaring a `pki` block. The CA, certificate and CRL
defaults carry policies that admit the library's internal
`AshPki.Actors.System` actors and any actor with `role: :admin`;
`AshPki.EnrollmentToken` has no authorizer.

## mTLS and the trust model

`AshPki.Plug.MTLS` authenticates the client certificate of a request
against the CAs and certificates held in the resources and assigns the
verified peer to `conn.assigns.ash_pki_actor` for use by Ash policies:

```elixir
plug AshPki.Plug.MTLS, certificate: MyApp.Certificate
```

### What anchors trust

* CA rows with `role: :root` and `status: :active`.
* Certificates in the PEM files listed under
  `config :ash_pki, :pinned_roots` (or passed as the plug's
  `:trust_anchors` option, which replaces the default set). This is how
  you explicitly mark a certificate that has no root row as trusted, for
  example an offline root above an intermediate you registered.

Nothing else. An intermediate CA row is used to *build* the path from a
client certificate up to an anchor and is validated like any other
certificate on that path; it never anchors trust by itself. If the path
does not end at an anchor, the certificate is rejected.

### What is verified on every request

1. **Path to an anchor.** A chain leaf -> active intermediates -> anchor
   must exist, with each certificate's signature made by the next one's
   key (matching names alone are not enough).
2. **RFC 5280 path validation** of that chain
   (`:public_key.pkix_path_validation/3`): validity period of every
   certificate, basic constraints (only CA certificates may issue),
   path length constraints, `keyCertSign` on CA certificates, name
   constraints, no unhandled critical extensions. The anchor must also
   be inside its validity period.
3. **Fitness for client authentication.** The leaf must not be a CA
   certificate; its key usage, if present, must include
   `digitalSignature`; and any certificate on the path that carries an
   extended key usage extension must allow `clientAuth`. A certificate
   without the extension is unrestricted (RFC 5280), which is what
   secure-element device certificates usually look like.
4. **CA status.** A CA row that is `:rotated` (retired) or `:revoked`
   takes no part in path building, so everything issued under it stops
   validating immediately, without waiting for a CRL. Pinning a
   certificate does not override its row being rotated or revoked.
5. **Leaf status.** The certificate's row in the `Certificate` resource
   must be `:active`; a `:revoked` or `:expired` row is always rejected.
   A certificate with no row is rejected, unless the plug is configured
   with `require_known_certificate: false`. In that mode a certificate
   without a row is still checked against the issuing CA's current
   published CRL.

If the data layer cannot be read, the request is rejected.

### What is not verified

* **Possession of the private key** is not checked by the plug. With
  TLS terminated by the BEAM web server that is the TLS handshake's job:
  configure the listener with `verify: :verify_peer` and
  `fail_if_no_peer_cert: true` (plus `cacerts` that let the handshake
  complete), and the plug reads the certificate from the connection.
* **OCSP and third-party CRLs** are not consulted. Revocation comes from
  this application's own `Certificate`, `CertificateAuthority` and
  `RevocationList` rows.
* **Certificate policies** are not processed, and no hostname or subject
  matching is done: mapping a certificate to a device or user is the
  application's job (`actor.subject_dn`, `actor.san`,
  `actor.certificate_id`).
* The CA and certificate rows are read from the data layer on every
  request; there is no cache to invalidate, and no latency budget
  either. Put the plug only in front of routes that need it.

### Behind a TLS-terminating proxy

When a reverse proxy terminates TLS, the application never sees the
handshake and has to take the proxy's word for the certificate, passed
in a request header. A header can be sent by anyone who can reach the
application, and certificates are public, so header mode is off by
default and can only be enabled together with the addresses of the
proxies you trust:

```elixir
plug AshPki.Plug.MTLS,
  header_mode: {:enabled, "x-client-cert", trusted_proxies: ["10.0.12.0/24", "::1"]}
```

* `trusted_proxies` (IP addresses or CIDR ranges) is required; without
  it the plug raises at startup.
* The address checked is the TCP peer of the connection, not
  `conn.remote_ip` (which `X-Forwarded-For` handling rewrites). A
  request from any other address is rejected, with or without the
  header. So is a request with more than one such header.
* The header carries the URL-encoded PEM certificate (nginx:
  `proxy_set_header X-Client-Cert $ssl_client_escaped_cert;`).
* Everything under "What is verified" applies unchanged.
* The proxy must itself require and verify client certificates
  (`ssl_verify_client on;` or equivalent), since it is what proves key
  possession, and must set the header on every request so a
  client-supplied value never passes through. The plug cannot check
  either; a misconfigured trusted proxy defeats the scheme.

## Key strategies

`AshPki.KeyStrategy` is a behaviour; each implementation decides how key
material is stored and used. The strategy is a per-CA attribute
(`key_strategy`), not application config.

* `:software` (`AshPki.KeyStrategy.Software`) - keys generated by the
  application and stored as PEM in the CA row's key descriptor. Suitable
  for development and small fleets. The private key is stored
  unencrypted; anyone who can read the row can sign as the CA.
* `:pkcs11` (`AshPki.KeyStrategy.PKCS11`) - the CA key lives in a
  PKCS#11 token (HSM, smart card, SoftHSM2) and never leaves it.
  Signing goes through OpenSSL's `pkcs11` engine (libp11). The
  descriptor holds the module path, the key's PKCS#11 URI, the
  algorithm, the public key and the *name* of the environment variable
  with the PIN. Requires an Erlang/OTP built against OpenSSL 3.x with
  engine support; see the module documentation for the details and
  limits. Tested in CI against SoftHSM2.
* `:imported` (`AshPki.KeyStrategy.Imported`) - only the certificate is
  known (a silicon vendor's signer CA for ATECC / OPTIGA / EdgeLock
  parts). Such a CA can anchor or chain trust and have device
  certificates imported under it, but cannot issue or publish CRLs.

`create_root` and `create_intermediate` generate the key and therefore
only work with `:software`. A CA on a key that already exists is created
with `register`:

```elixir
# Key generated in the token beforehand, e.g.
#   pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login \
#     --keypairgen --key-type EC:prime256v1 --label root-key
descriptor = %{
  "type" => "pkcs11",
  "module_path" => "/usr/lib/softhsm/libsofthsm2.so",
  "key_id" => "pkcs11:token=ca;object=root-key;type=private",
  "algorithm" => "ecdsa",
  "public_key_pem" => File.read!("root-key.pub.pem"),
  "pin_env" => "CA_TOKEN_PIN"
}

# Self-sign a root with the token key ...
{:ok, root} =
  MyApp.CertificateAuthority.register("root",
    %{key_strategy: :pkcs11, key_descriptor: descriptor, subject_dn: "/CN=Root"},
    actor: admin)

# ... or have an existing CA sign an intermediate for a token key
# (`parent_id: root.id`), or record a certificate that already exists
# (`certificate_pem: pem`), e.g. a vendor CA:
{:ok, vendor} =
  MyApp.CertificateAuthority.register("vendor-signer",
    %{key_strategy: :imported, certificate_pem: vendor_pem},
    actor: admin)
```

`register` checks that the certificate is a CA certificate, that it
belongs to the descriptor's key, that it was issued by `parent_id` when
one is given, and, for signing strategies, that the key can actually
produce a signature matching the public key. A self-signed certificate
becomes a `:root` (a trust anchor); anything else an `:intermediate`.

A CA is taken out of service with `rotate` (retired) or `revoke`. Both
stop it issuing and stop everything below it validating.

## Bulk import

`AshPki.Certificate.Bulk` and `mix ash_pki.import_certs` handle the
production-line flow where a silicon vendor (ATECC, OPTIGA, EdgeLock)
hands over a manifest of pre-issued device certs:

```sh
# CSV: serial,certificate_pem,vendor[,vendor_meta]
mix ash_pki.import_certs --issuer intermediate --csv vendor_manifest.csv

# Concatenated PEM bundle
mix ash_pki.import_certs --issuer intermediate --bundle device_certs.pem \
                         --vendor atecc608

# Single PEM
mix ash_pki.import_certs --issuer intermediate --cert device_001.pem \
                         --vendor optiga_trust_m
```

Vendor-specific manifests almost always need a one-time conversion to
the CSV shape; that conversion is the operator's job (or the silicon
vendor's tooling). Rows that fail validation are skipped and reported
with their (line / cert index, reason) — the rest of the manifest is
not aborted.

## Demo

```sh
mix deps.get
mix ash_pki.init --out priv/pki
mix ash_pki.gen.cert --issuer intermediate \
                     --subject "/CN=device-001/O=Example" \
                     --name device-001 \
                     --san dns:device-001.local
openssl verify -CAfile priv/pki/root_ca.pem \
               -untrusted priv/pki/intermediate_ca.pem \
               priv/pki/device-001.cert.pem
```

The tasks operate on the resources registered under `config :ash_pki`
(see above). With the ETS-backed defaults nothing outlives a `mix`
invocation, so `ash_pki.init` also writes the CAs to
`priv/pki/ash_pki.json` and `ash_pki.gen.cert` reloads them from there.
With a durable data layer that file is neither written nor read.
`mix ash_pki.import_certs` is only useful against a durable data layer.

## Data layer

The default resources use `Ash.DataLayer.Ets` so the demo and tests run
without a database. Operator-owned resources pick whichever data layer
they want — the extensions are data-layer agnostic.

## Out of scope (v0.1)

* A cloud KMS key strategy, and generating keys inside a PKCS#11 token.
* Serving CRLs: `RevocationList.publish` signs and stores a CRL, but
  there is no HTTP endpoint and issued certificates carry no CRL
  distribution point. The mTLS plug checks revocation through the
  certificate row's `status`, not through a CRL.
* Enrollment: `EnrollmentToken` only mints, looks up and marks tokens
  used; checking expiry / reuse and issuing the certificate is the
  consuming application's job.
* Cross-CA federation, cross-signing on rotation, ACME issuance, OCSP
  responder, certificate transparency log integration.
* Vendor-specific manifest decoding for pre-provisioned certs (convert
  to the CSV shape first).

## Tests

```sh
mix test
```

CI additionally runs `mix deps.unlock --check-unused`, `mix deps.audit`,
`mix format --check-formatted`, `mix compile --warnings-as-errors`,
`mix credo --strict`, `mix sobelow` and `mix dialyzer`.

The PKCS#11 tests need SoftHSM2 and are skipped unless it is set up:

```sh
sudo apt-get install softhsm2 opensc libengine-pkcs11-openssl
SOFTHSM2_CONF=/tmp/ash_pki_softhsm/softhsm2.conf mix test
```

Tests cover CA bootstrap, intermediate signing, leaf issuance, chain
validation, revocation + CRL publication, the mTLS plug across
known/unknown/revoked cert paths, and the resource-extension pattern
applied to consumer-owned modules.
