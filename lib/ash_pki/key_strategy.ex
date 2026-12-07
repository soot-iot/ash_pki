defmodule AshPki.KeyStrategy do
  @moduledoc """
  Behavior implemented by every key-storage and signing strategy.

  Each `CertificateAuthority` row carries an opaque `descriptor` map alongside
  a strategy name. The strategy decides what the descriptor contains and is
  the only code that knows how to use it. This is the boundary that lets
  software keys, HSM-backed keys (`:pkcs11`) and pre-provisioned
  device keys (`:imported`) share a single resource model.

  Mirror of the `ash_authentication` strategy pattern.

  ## Surface

  Implementations *must* provide `c:name/0` and `c:can_sign?/0`. The signing
  callbacks (`c:self_sign/3`, `c:csr/3`, `c:sign_csr/4`, `c:sign_crl/4`,
  `c:sign/3`) return `{:error, :no_signing_capability}` on read-only
  strategies like `:imported`. `c:generate/1` returns an error on strategies
  whose keys are provisioned outside the application (`:pkcs11`,
  `:imported`); CAs on such keys are created with the
  `CertificateAuthority` `register` action instead of `create_root` /
  `create_intermediate`.
  """

  @type descriptor :: map()
  @type opts :: keyword()

  @doc "The strategy's atom name; matches the `key_strategy` field on the resource."
  @callback name() :: atom()

  @doc """
  Whether this strategy can produce signatures.

  Pre-provisioned device strategies (`:imported`) only hold public material
  and return `false` here.
  """
  @callback can_sign?() :: boolean()

  @doc """
  Generate a fresh key pair and return a descriptor for storage.

  Options:
    * `:type`  — `:ec` (default) or `:rsa`
    * `:curve` — EC curve name, default `:secp256r1`
    * `:bits`  — RSA key size, default `2048`
  """
  @callback generate(opts()) :: {:ok, descriptor()} | {:error, term()}

  @doc "Return the public key encoded in the descriptor."
  @callback public_key(descriptor()) :: {:ok, X509.PublicKey.t()} | {:error, term()}

  @doc """
  Build a certificate signing request for the descriptor's key.

  Used to have a parent CA sign the certificate of a CA whose key this
  strategy holds.
  """
  @callback csr(descriptor(), subject :: String.t(), opts()) ::
              {:ok, X509.CSR.t()} | {:error, term()}

  @doc """
  Sign a CSR using the descriptor's key, producing an OTPCertificate.

  Options:
    * `:subject` — the subject of the certificate, as a string
      (`"/O=Acme/CN=device-1"`) or an `X509.RDNSequence`. It replaces the
      subject the CSR asks for. Without it (or with `nil`) the CSR's
      subject is used.
    * `:template`, `:validity_days`, `:extensions`, `:hash`, `:serial` —
      as for `X509.Certificate.new/5`.
  """
  @callback sign_csr(
              descriptor(),
              csr :: X509.CSR.t(),
              issuer_cert :: X509.Certificate.t(),
              opts()
            ) :: {:ok, X509.Certificate.t()} | {:error, term()}

  @doc "Produce a self-signed certificate (root CA bootstrap)."
  @callback self_sign(descriptor(), subject :: String.t(), opts()) ::
              {:ok, X509.Certificate.t()} | {:error, term()}

  @doc "Sign a CRL TBS list."
  @callback sign_crl(
              descriptor(),
              issuer_cert :: X509.Certificate.t(),
              entries :: [X509.CRL.Entry.t()],
              opts()
            ) :: {:ok, X509.CRL.t()} | {:error, term()}

  @doc """
  Sign an arbitrary body with the descriptor's key, returning the raw
  signature bytes.

  Useful for signing payloads that aren't certificates or CRLs — the
  contract bundle in `soot_contracts` is the driving case. Strategies
  that hold no signing material (`:imported`) return
  `{:error, :no_signing_capability}`.

  Options:
    * `:digest_alg` — atom passed to `:public_key.sign/3`. Default
      `:sha256`.
  """
  @callback sign(descriptor(), body :: binary(), opts()) ::
              {:ok, binary()} | {:error, term()}

  @doc """
  Import an externally-generated public certificate (e.g. ATECC, OPTIGA).

  The strategy stores enough to identify and verify the key but never holds
  signing material.
  """
  @callback import_public(cert_pem :: binary(), opts()) ::
              {:ok, descriptor()} | {:error, term()}

  @optional_callbacks [import_public: 2]
end
