defmodule AshPki.RegistryTest do
  # Not async: changes the :ash_pki application environment.
  use ExUnit.Case, async: false

  alias AshPki.Test.Custom

  @keys [:certificate_authority, :certificate, :revocation_list, :enrollment_token]

  setup do
    previous =
      for key <- @keys, {:ok, value} <- [Application.fetch_env(:ash_pki, key)], do: {key, value}

    Enum.each(@keys, &Application.delete_env(:ash_pki, &1))

    on_exit(fn ->
      Enum.each(@keys, &Application.delete_env(:ash_pki, &1))
      Enum.each(previous, fn {key, value} -> Application.put_env(:ash_pki, key, value) end)
    end)
  end

  test "defaults to the library resources" do
    assert AshPki.certificate_authority() == AshPki.CertificateAuthority
    assert AshPki.certificate() == AshPki.Certificate
    assert AshPki.revocation_list() == AshPki.RevocationList
    assert AshPki.enrollment_token() == AshPki.EnrollmentToken
  end

  test "naming the CA is enough: its pki block supplies certificate and revocation list" do
    Application.put_env(:ash_pki, :certificate_authority, Custom.CertificateAuthority)

    assert AshPki.certificate_authority() == Custom.CertificateAuthority
    assert AshPki.certificate() == Custom.Certificate
    assert AshPki.revocation_list() == Custom.RevocationList
    assert AshPki.enrollment_token() == AshPki.EnrollmentToken
  end

  test "explicit keys win over the CA's pki block" do
    Application.put_env(:ash_pki, :certificate_authority, Custom.CertificateAuthority)
    Application.put_env(:ash_pki, :certificate, AshPki.Certificate)
    Application.put_env(:ash_pki, :revocation_list, AshPki.RevocationList)
    Application.put_env(:ash_pki, :enrollment_token, Custom.EnrollmentToken)

    assert AshPki.certificate() == AshPki.Certificate
    assert AshPki.revocation_list() == AshPki.RevocationList
    assert AshPki.enrollment_token() == Custom.EnrollmentToken
  end
end
