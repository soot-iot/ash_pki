defmodule AshPki do
  @moduledoc """
  PKI primitives as an Ash extension.

  Provides Ash resources for `CertificateAuthority`, `Certificate`,
  `RevocationList`, and `EnrollmentToken`, plus a key-strategy behavior, an
  mTLS plug, and mix tasks for bootstrapping a CA hierarchy.

  See `AshPki.Domain` for the resources and `AshPki.Plug.MTLS` for
  terminating mTLS in front of an Ash app.
  """

  @typedoc "PEM-encoded certificate string"
  @type pem :: binary()

  @typedoc "Hex-encoded SHA-256 fingerprint of a certificate (DER)"
  @type fingerprint :: String.t()

  @typedoc "Big-int serial number rendered as a decimal string"
  @type serial :: String.t()

  @doc """
  Returns the configured key strategy module for the given strategy name.
  """
  @spec key_strategy(atom()) :: module()
  def key_strategy(:software), do: AshPki.KeyStrategy.Software
  def key_strategy(:imported), do: AshPki.KeyStrategy.Imported
  def key_strategy(:pkcs11), do: AshPki.KeyStrategy.PKCS11

  @doc """
  The URL at which the CRL of the CA with id `ca_id` is published, or
  `nil` when no base URL is configured.

      config :ash_pki, crl_base_url: "https://pki.example.com/crl"

  With that set, `"https://pki.example.com/crl/<ca id>.crl"` is written
  into the CRL distribution point extension of every certificate the CA
  issues (leaf certificates and subordinate CA certificates). It is the
  path `AshPki.Plug.CRL` serves when mounted at the base URL. The value
  is read when a certificate is issued, so it can come from
  `config/runtime.exs`. Certificates issued while it was unset carry no
  distribution point.
  """
  @spec crl_distribution_point(String.t()) :: String.t() | nil
  def crl_distribution_point(ca_id) do
    case Application.get_env(:ash_pki, :crl_base_url) do
      base when is_binary(base) and base != "" ->
        String.trim_trailing(base, "/") <> "/" <> to_string(ca_id) <> ".crl"

      _ ->
        nil
    end
  end

  @doc false
  # Extension keyword for X509 templates; empty when nothing is configured.
  def crl_distribution_point_extension(ca_id) do
    case crl_distribution_point(ca_id) do
      nil -> []
      url -> [crl_distribution_points: X509.Certificate.Extension.crl_distribution_points([url])]
    end
  end

  @doc """
  Resource module for `CertificateAuthority`: `config :ash_pki,
  certificate_authority: MyApp.CertificateAuthority`, or the library
  default.
  """
  @spec certificate_authority() :: module()
  def certificate_authority,
    do: Application.get_env(:ash_pki, :certificate_authority, AshPki.CertificateAuthority)

  @doc """
  Resource module for `Certificate`: `config :ash_pki, certificate:`
  when set, otherwise the `certificate` named in the `pki` block of
  `certificate_authority/0`.
  """
  @spec certificate() :: module()
  def certificate do
    Application.get_env(:ash_pki, :certificate) ||
      AshPki.Resource.CertificateAuthority.Info.pki_certificate!(certificate_authority())
  end

  @doc """
  Resource module for `RevocationList`: `config :ash_pki,
  revocation_list:` when set, otherwise the `revocation_list` named in
  the `pki` block of `certificate_authority/0`.
  """
  @spec revocation_list() :: module()
  def revocation_list do
    Application.get_env(:ash_pki, :revocation_list) ||
      AshPki.Resource.CertificateAuthority.Info.pki_revocation_list!(certificate_authority())
  end

  @doc "Resource module for `EnrollmentToken` (`config :ash_pki, enrollment_token:` or the library default)."
  @spec enrollment_token() :: module()
  def enrollment_token,
    do: Application.get_env(:ash_pki, :enrollment_token, AshPki.EnrollmentToken)
end
