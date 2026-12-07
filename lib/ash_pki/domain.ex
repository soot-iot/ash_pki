defmodule AshPki.Domain do
  @moduledoc """
  Ash domain of the ETS-backed default resources shipped with `ash_pki`
  (`AshPki.CertificateAuthority`, `AshPki.Certificate`,
  `AshPki.RevocationList`, `AshPki.EnrollmentToken`).

  An application that owns its PKI resources gives them a domain of its
  own that lists them; `mix ash_pki.install` generates one. This domain
  sets `allow_unregistered? true`, so a resource elsewhere may name it
  as its domain and still compile, but a resource that is not listed in
  its domain is not found by anything that enumerates `:ash_domains`.
  In particular `mix ash.codegen` generates no migrations for it. Do
  not rely on it for resources that need tables.
  """

  use Ash.Domain,
    otp_app: :ash_pki,
    validate_config_inclusion?: false

  resources do
    allow_unregistered? true

    resource AshPki.CertificateAuthority
    resource AshPki.Certificate
    resource AshPki.RevocationList
    resource AshPki.EnrollmentToken
  end
end
