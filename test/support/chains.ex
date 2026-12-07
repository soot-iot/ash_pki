defmodule AshPki.Test.Chains do
  @moduledoc """
  Hand-built certificates for path-validation tests, including ones the
  resource actions refuse to produce (expired, wrong usage, a leaf acting
  as a CA). `seed_ca!/3` writes a CA row straight into the data layer so
  the plug can be tested against a store that holds such certificates.
  """

  alias X509.Certificate.Extension

  def key, do: X509.PrivateKey.new_ec(:secp256r1)

  @doc "Self-signed root. Returns `{cert, key}`."
  def root(subject \\ "/CN=chain-root", opts \\ []) do
    key = key()
    {X509.Certificate.self_signed(key, subject, Keyword.put_new(opts, :template, :root_ca)), key}
  end

  @doc "Certificate for a fresh key signed by `{issuer, issuer_key}`. Returns `{cert, key}`."
  def issue({issuer, issuer_key}, subject, opts) do
    key = key()
    cert = X509.Certificate.new(X509.PublicKey.derive(key), subject, issuer, issuer_key, opts)
    {cert, key}
  end

  def intermediate(issuer, subject \\ "/CN=chain-int", opts \\ []) do
    issue(issuer, subject, Keyword.put_new(opts, :template, :ca))
  end

  @doc "End-entity certificate with the given extended key usages."
  def leaf(issuer, subject \\ "/CN=chain-leaf", opts \\ []) do
    {ekus, opts} = Keyword.pop(opts, :ext_key_usage, [:clientAuth])
    {key_usage, opts} = Keyword.pop(opts, :key_usage, [:digitalSignature])

    extensions =
      [
        basic_constraints: Extension.basic_constraints(false),
        key_usage: Extension.key_usage(key_usage),
        subject_key_identifier: true,
        authority_key_identifier: true
      ] ++ if(ekus, do: [ext_key_usage: Extension.ext_key_usage(ekus)], else: [])

    template = %X509.Certificate.Template{validity: 30, hash: :sha256, extensions: extensions}
    issue(issuer, subject, Keyword.put(opts, :template, template))
  end

  @doc "A validity that ended yesterday."
  def expired do
    now = DateTime.utc_now()

    X509.Certificate.Validity.new(
      DateTime.add(now, -10 * 86_400, :second),
      DateTime.add(now, -86_400, :second)
    )
  end

  @doc "Insert a CA row for `cert` without going through the actions."
  def seed_ca!(cert, name, attrs \\ %{}) do
    {not_before, not_after} = AshPki.PKI.validity_window(cert)

    Ash.Seed.seed!(
      AshPki.CertificateAuthority,
      Map.merge(
        %{
          name: name,
          role: :intermediate,
          key_strategy: :imported,
          certificate_pem: X509.Certificate.to_pem(cert),
          subject_dn: AshPki.PKI.subject_string(cert),
          serial: AshPki.PKI.serial_string(cert),
          fingerprint: AshPki.PKI.fingerprint(cert),
          not_before: not_before,
          not_after: not_after,
          status: :active
        },
        attrs
      )
    )
  end
end
