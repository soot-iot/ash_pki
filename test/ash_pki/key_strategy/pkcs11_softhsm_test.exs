defmodule AshPki.KeyStrategy.PKCS11SoftHSMTest do
  @moduledoc """
  The PKCS#11 strategy against a real token (SoftHSM2): keys are
  generated in the token with `pkcs11-tool`, CAs are registered through
  the `register` action, and everything they sign is verified with the
  public key alone.
  """
  use AshPki.DataCase, async: false

  alias AshPki.KeyStrategy.PKCS11
  alias AshPki.Test.SoftHSM

  @moduletag :softhsm

  setup_all do
    hsm = SoftHSM.setup!()
    on_exit(fn -> File.rm_rf!(hsm.dir) end)

    {:ok,
     ec: SoftHSM.generate_key!(hsm, "root-key", "EC:prime256v1"),
     rsa: SoftHSM.generate_key!(hsm, "issuing-key", "rsa:2048"),
     spare: SoftHSM.generate_key!(hsm, "spare-key", "EC:prime256v1")}
  end

  defp register_root!(descriptor, name \\ "hsm-root") do
    AshPki.CertificateAuthority.register!(
      name,
      %{
        key_strategy: :pkcs11,
        key_descriptor: descriptor,
        subject_dn: "/CN=#{name}/O=AshPki Test"
      },
      authorize?: false
    )
  end

  defp cert(row), do: X509.Certificate.from_pem!(row.certificate_pem)

  test "raw signatures come from the token key", %{ec: ec, rsa: rsa} do
    for descriptor <- [ec, rsa] do
      assert {:ok, signature} = PKCS11.sign(descriptor, "payload", [])
      {:ok, public} = PKCS11.public_key(descriptor)
      assert :public_key.verify("payload", :sha256, signature, public)
      refute :public_key.verify("other", :sha256, signature, public)
    end
  end

  test "register self-signs a root with the token key", %{ec: ec} do
    root = register_root!(ec)

    assert root.role == :root
    assert root.key_strategy == :pkcs11
    assert root.status == :active
    refute Map.has_key?(root.key_descriptor, "private_key_pem")

    {:ok, public} = PKCS11.public_key(ec)
    assert X509.Certificate.public_key(cert(root)) == public
    assert :public_key.pkix_is_self_signed(cert(root))
    assert :public_key.pkix_verify(X509.Certificate.to_der(cert(root)), public)
    assert AshPki.PKI.ca?(cert(root))
  end

  test "a token-held root signs a software intermediate, which issues a client cert that passes mTLS",
       %{ec: ec} do
    root = register_root!(ec)
    intermediate = Factories.fresh_intermediate!(root.id, "sw-under-hsm")
    {_key, leaf} = Factories.issue_cert!(intermediate.id, "/CN=device-1")

    assert {:ok, [_, _, _]} =
             AshPki.PKI.verify(cert(leaf), [cert(root)], [cert(intermediate)],
               purpose: :client_auth
             )

    assert {:ok, actor} = AshPki.Plug.MTLS.authenticate(cert(leaf), [])
    assert actor.certificate_id == leaf.id
  end

  test "register has a parent CA sign an intermediate whose key is in the token, and it issues",
       %{ec: ec, rsa: rsa} do
    root = register_root!(ec)

    issuing =
      AshPki.CertificateAuthority.register!(
        "hsm-issuing",
        %{
          key_strategy: :pkcs11,
          key_descriptor: rsa,
          subject_dn: "/CN=hsm-issuing",
          parent_id: root.id
        },
        authorize?: false
      )

    assert issuing.role == :intermediate
    assert issuing.parent_id == root.id
    assert {:ok, _} = AshPki.PKI.verify(cert(issuing), [cert(root)], [])

    {_key, leaf} = Factories.issue_cert!(issuing.id, "/CN=device-2")
    assert {:ok, actor} = AshPki.Plug.MTLS.authenticate(cert(leaf), [])
    assert actor.issuer_id == issuing.id
  end

  test "a token-held CA issues with a :subject that replaces the CSR's", %{ec: ec} do
    root = register_root!(ec)
    {private, csr, csr_pem} = Factories.fresh_keypair_and_csr("/O=claimed/CN=claimed")

    {:ok, leaf} =
      AshPki.Certificate.issue(root.id, csr_pem, %{subject: "/O=tenant-1/CN=device-1"},
        authorize?: false
      )

    assert leaf.subject_dn == "/O=tenant-1/CN=device-1"
    assert X509.Certificate.public_key(cert(leaf)) == X509.PublicKey.derive(private)
    assert {:ok, _} = AshPki.PKI.verify(cert(leaf), [cert(root)], [], purpose: :client_auth)

    # The strategy itself: override, and the CSR's subject without one.
    {:ok, overridden} = PKCS11.sign_csr(ec, csr, cert(root), subject: "/CN=other")
    assert AshPki.PKI.subject_string(overridden) == "/CN=other"

    {:ok, default} = PKCS11.sign_csr(ec, csr, cert(root), [])
    assert AshPki.PKI.subject_string(default) == "/O=claimed/CN=claimed"

    {:ok, public} = PKCS11.public_key(ec)
    assert :public_key.pkix_verify(X509.Certificate.to_der(overridden), public)
  end

  test "register accepts an existing certificate for the token key", %{ec: ec} do
    {:ok, existing} = PKCS11.self_sign(ec, "/CN=made elsewhere", [])

    root =
      AshPki.CertificateAuthority.register!(
        "hsm-existing",
        %{
          key_strategy: :pkcs11,
          key_descriptor: ec,
          certificate_pem: X509.Certificate.to_pem(existing)
        },
        authorize?: false
      )

    assert root.role == :root
    assert root.fingerprint == AshPki.PKI.fingerprint(existing)
  end

  test "register refuses a certificate that belongs to another key", %{ec: ec, spare: spare} do
    {:ok, other} = PKCS11.self_sign(spare, "/CN=other key", [])

    assert {:error, error} =
             AshPki.CertificateAuthority.register(
               "hsm-mismatch",
               %{
                 key_strategy: :pkcs11,
                 key_descriptor: ec,
                 certificate_pem: X509.Certificate.to_pem(other)
               },
               authorize?: false
             )

    assert Exception.message(error) =~ "certificate_key_mismatch"
  end

  test "register refuses a descriptor whose public key is not the token key's", %{
    ec: ec,
    spare: spare
  } do
    lying = %{ec | "public_key_pem" => spare["public_key_pem"]}

    assert {:error, error} =
             AshPki.CertificateAuthority.register(
               "hsm-lying",
               %{key_strategy: :pkcs11, key_descriptor: lying, subject_dn: "/CN=lying"},
               authorize?: false
             )

    assert Exception.message(error) =~ "failed to register CA"
  end

  test "a CRL is signed by the token key", %{ec: ec} do
    root = register_root!(ec)
    {_key, leaf} = Factories.issue_cert!(root.id, "/CN=to-revoke")
    {:ok, _} = AshPki.Certificate.revoke(leaf, %{reason: :key_compromise}, authorize?: false)

    {:ok, row} = AshPki.RevocationList.publish(root.id, authorize?: false)
    crl = X509.CRL.from_pem!(row.crl_pem)

    assert X509.CRL.valid?(crl, cert(root))
    assert [entry] = X509.CRL.list(crl)
    assert Integer.to_string(X509.CRL.Entry.serial(entry)) == leaf.serial
  end

  test "an unknown key in the token is an error, not a crash", %{ec: ec} do
    missing = %{ec | "key_id" => String.replace(ec["key_id"], "root-key", "no-such-key")}
    assert {:error, {:pkcs11_signing_failed, _}} = PKCS11.sign(missing, "payload", [])
  end

  test "create_root cannot generate token keys and points at register" do
    assert {:error, error} =
             AshPki.CertificateAuthority.create_root(
               "hsm-generated",
               "/CN=nope",
               %{key_strategy: :pkcs11},
               authorize?: false
             )

    assert Exception.message(error) =~ "register"
  end
end
