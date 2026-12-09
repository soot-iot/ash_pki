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

or let the Igniter installer do the wiring:

```sh
mix igniter.install ash_pki
mix ash.setup
```

It composes `ash_postgres.install` and generates, under `lib/<app>/`, a
`<App>.Pki` domain with the four Postgres-backed resources described
below (`<App>.CertificateAuthority`, `<App>.Certificate`,
`<App>.RevocationList`, `<App>.EnrollmentToken`), each with the default
policies. It adds `<App>.Pki` to your `:ash_domains`, registers the
resources under `config :ash_pki`, and writes their migration
(`install_ash_pki`). It also sets `config :ash,
default_string_length_count: :codepoints` if your application has not
chosen a value.

Requires Elixir 1.18+ (developed and tested on Elixir 1.20 / OTP 29) and
Ash 3.40+. Ash requires the host application to choose how string length
is counted; without the installer, add:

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

Your resources belong to a domain of your own that lists them
(`MyApp.PKI` above). `AshPki.Domain` only holds the library's ETS-backed
defaults. It does accept resources it does not list, but such resources
are invisible to anything that walks `:ash_domains`, so
`mix ash.codegen` would never create their tables.

### How the resources find each other

Two things need to know which modules make up a PKI, and they are
answered in two places on purpose:

* **A resource needs its siblings**, at compile time for relationships
  and at run time inside actions (`issue` loads the CA, `publish` reads
  the revoked certificates). That is the `pki do ... end` block on each
  resource. No application config is involved, so several independent
  hierarchies can live in one application.
* **Code that is not handed a resource module needs an entry point**:
  the `mix ash_pki.*` tasks, `AshPki.Plug.CRL`, and libraries built on
  `ash_pki` call `AshPki.certificate_authority/0`,
  `AshPki.certificate/0`, `AshPki.revocation_list/0` and
  `AshPki.enrollment_token/0`. Those read `config :ash_pki`:

  ```elixir
  config :ash_pki,
    certificate_authority: MyApp.CertificateAuthority,
    enrollment_token: MyApp.EnrollmentToken
  ```

  `certificate/0` and `revocation_list/0` follow the configured CA's
  `pki` block, so naming the CA is enough. They can still be set
  explicitly (`certificate:`, `revocation_list:`) to point the
  application at a different module than the CA's block names.
  Everything falls back to the library defaults.

The four extensions:

* `AshPki.Resource.CertificateAuthority` — root + intermediate CAs.
  Injects the `create_root` / `create_intermediate` / `register` /
  `rotate` / `revoke` actions and `:issued_certificates` /
  `:revocation_lists` has_many relationships.
* `AshPki.Resource.Certificate` — leaf certs. Injects `issue` (sign a
  CSR), `import_certificate` (pre-provisioned device cert), `revoke`.
  `issue` takes the certificate's subject from the CSR unless it is
  given a `:subject` (`"/O=Acme/CN=device-1"`), which replaces it. A
  CSR's subject is whatever the requester typed; pass `:subject` whenever
  something downstream (a broker, a proxy, an audit log) reads identity
  from the certificate's name.
* `AshPki.Resource.RevocationList` — signed CRLs per CA with a sequence
  number and a current/superseded status (`publish`).
* `AshPki.Resource.EnrollmentToken` — short-lived, single-use bootstrap
  credential, hashed at rest: `mint`, `find_by_plaintext`, `consume`.
  (No siblings; no `pki` block needed.)

Anything you declare yourself (an attribute, an action, an identity, the
`:issuer` relationship) takes precedence — the extensions use
`add_new_*` builders that no-op when the entity already exists.

If you don't need any customization, the library also ships
zero-configuration defaults — `AshPki.Certificate`,
`AshPki.CertificateAuthority`, `AshPki.RevocationList`, and
`AshPki.EnrollmentToken` — backed by `Ash.DataLayer.Ets`. Every
extension's `pki` options default to those modules, so the defaults work
without anyone declaring a `pki` block.

### Policies

The extensions inject no policies; a resource you write decides who may
do what. The four library defaults and the four resources generated by
the installer all use `Ash.Policy.Authorizer` with the same rules: any
actor with `role: :admin` may do everything, the library's internal
`AshPki.Actors.System` actors may do what their subsystem needs
(`:issuer`, `:crl_publisher`, `:trust_loader`, `:mtls_resolver`,
`:enroller`), and everything else, including a call with no actor, is
forbidden.

## Revocation and CRLs

`Certificate.revoke/2` marks a certificate revoked and
`CertificateAuthority.revoke/1` a CA; the mTLS plug honours both
immediately. For relying parties outside the application,
`RevocationList.publish(ca_id)` signs a CRL listing the CA's revoked
certificates and revoked subordinate CAs, stores it with the next
sequence number and supersedes the previous one. Publishing is not
triggered by revoking: call it after a revocation and on a schedule
shorter than `next_update_in_days` (default 7). Concurrent publishes for
one CA are serialised, so sequence numbers are never duplicated.

`AshPki.Plug.CRL` serves the current CRL of each CA:

```elixir
forward "/crl", to: AshPki.Plug.CRL
# GET /crl/<ca id>.crl  -> DER, application/pkix-crl
# GET /crl/<ca id>.pem  -> PEM
```

Tell the library the public URL of that mount and every certificate a CA
issues from then on (leaf and subordinate CA certificates) carries a CRL
distribution point `"<base>/<issuing ca id>.crl"`:

```elixir
config :ash_pki, crl_base_url: "https://pki.example.com/crl"
```

Without it certificates carry no distribution point.

## Enrollment tokens

```elixir
enroller = AshPki.Actors.system(:enroller)

{:ok, token} = MyApp.EnrollmentToken.mint(:device, "serial-001", valid_until, actor: enroller)
plaintext = Ash.Resource.get_metadata(token, :plaintext_token)   # shown once; only a hash is stored

with {:ok, token} <- MyApp.EnrollmentToken.find_by_plaintext(plaintext, actor: enroller),
     {:ok, _used} <- MyApp.EnrollmentToken.consume(token, actor: enroller) do
  # issue the device certificate
end
```

`consume` succeeds only for a token that is unused and not past
`valid_until`, and that condition is part of the write: of any number of
concurrent attempts on one token exactly one succeeds, the rest get a
stale-record error. What a successful claim leads to (issuing a
certificate, activating a device) is the application's business.

## mTLS and the trust model

`AshPki.Plug.MTLS` authenticates the client certificate of a request
against the CAs and certificates held in the resources and assigns the
verified peer to `conn.assigns.ash_pki_actor` for use by Ash policies:

```elixir
plug AshPki.Plug.MTLS
```

The plug, `AshPki.Plug.CRL`, `AshPki.TrustStore` and
`AshPki.Certificate.Bulk` all work on the resources registered under
`config :ash_pki` (see above) unless a call names another one
(`certificate: MyApp.Certificate`). The plugs look the resource up on
every request, not in `init/1`, so it makes no difference whether the
framework initialises plugs at compile time or at runtime.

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

If the CA or certificate rows cannot be read, the request is not
authenticated: a failed certificate lookup is a 403, a failed CA read
raises (a 500). Nothing is accepted on the strength of stale or missing
data.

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
* Nothing is cached: the CA rows and the certificate row are read from
  the data layer on every request. Revocation therefore takes effect
  on the next request, at the cost of two reads per request. Put the
  plug only in front of routes that need it.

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
  unencrypted; anyone who can read the row in the database can sign as
  the CA. Within the application the descriptor (`key_descriptor`) is a
  private, `sensitive?` attribute: it is redacted when a CA record is
  inspected or logged, no action accepts it as plain input, and a field
  policy on the shipped and the generated `CertificateAuthority`
  hands it only to the `:issuer` and `:crl_publisher` system actors,
  the ones that sign. Every other actor that may read CAs, `:trust_loader`
  and the `:admin` role included, gets `%Ash.ForbiddenField{}` in its place. A resource you
  write yourself on the `AshPki.Resource.CertificateAuthority` extension
  needs the same `field_policies` block (copy it from
  `AshPki.CertificateAuthority`); calls with `authorize?: false` bypass
  it like every other policy.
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

The output directory holds private keys: the server key, a key per
`ash_pki.gen.cert`, and with ETS-backed resources the CA keys in
`ash_pki.json`. `ash_pki.init` therefore writes a `.gitignore` into it
that ignores the whole directory, and `ash_pki.gen.cert` one that
ignores `*.key.pem`, unless the directory already has a `.gitignore`.
Nothing in it has to be committed: the CAs and certificates are rows in
your database, and `ash_pki.init` writes the files again.

## Data layer

The default resources use `Ash.DataLayer.Ets` so the demo and tests run
without a database. Operator-owned resources pick whichever data layer
they want — the extensions are data-layer agnostic.

## Out of scope (v0.1)

* A cloud KMS key strategy, and generating keys inside a PKCS#11 token.
* Publishing CRLs automatically; delta CRLs.
* The enrollment flow around `EnrollmentToken` (issuing the certificate,
  activating a device).
* Encrypting `:software` private keys at rest.
* Cross-CA federation, cross-signing on rotation, ACME issuance, OCSP
  responder, certificate transparency log integration.
* Vendor-specific manifest decoding for pre-provisioned certs (convert
  to the CSV shape first).

## Tests

```sh
mix test
```

`test/integration/generated_app.sh` generates a throwaway application,
runs `mix ash_pki.install`, the migrations and the `mix ash_pki.*` tasks
in it against Postgres, and checks token and CRL concurrency there:

```sh
DATABASE_URL=ecto://postgres:postgres@127.0.0.1:5432/ash_pki_generated_app \
  test/integration/generated_app.sh
```

CI runs both of those, and additionally `mix deps.unlock --check-unused`, `mix deps.audit`,
`mix format --check-formatted`, `mix compile --warnings-as-errors`,
`mix credo --strict`, `mix sobelow` and `mix dialyzer`.

The suite includes the adversarial path-validation and header-spoofing
cases for the mTLS plug, and runs the plug behind a real TLS listener
(`test/ash_pki/plug/mtls_tls_test.exs`).

The PKCS#11 tests need SoftHSM2 and are skipped unless it is set up:

```sh
sudo apt-get install softhsm2 opensc libengine-pkcs11-openssl
SOFTHSM2_CONF=/tmp/ash_pki_softhsm/softhsm2.conf mix test
```

## Credo check for dependents

`ash_pki` ships `AshPki.Credo.NoAuthorizeFalse`, which flags
`authorize?: false` outside tests, seeds, scripts and demo code unless
the line (or the comment line above it) carries
`# authorize-bypass: <reason>`. It is compiled into `ash_pki` whenever
the project has `credo`, so a dependent only lists it:

```elixir
# .credo.exs
checks: %{enabled: [{AshPki.Credo.NoAuthorizeFalse, []}]}
```
