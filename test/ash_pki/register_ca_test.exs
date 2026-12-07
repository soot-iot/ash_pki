defmodule AshPki.RegisterCATest do
  use AshPki.DataCase, async: false

  alias AshPki.CertificateAuthority, as: CA
  alias AshPki.KeyStrategy.Software
  alias AshPki.Test.Chains

  defp message({:error, error}), do: Exception.message(error)

  describe "register with :imported (certificate only)" do
    test "a vendor root becomes an active root that cannot sign" do
      {vendor_root, vendor_key} = Chains.root("/CN=Vendor Root")

      {:ok, ca} =
        CA.register(
          "vendor-root",
          %{key_strategy: :imported, certificate_pem: X509.Certificate.to_pem(vendor_root)},
          authorize?: false
        )

      assert ca.role == :root
      assert ca.key_descriptor["type"] == "imported"
      refute Map.has_key?(ca.key_descriptor, "private_key_pem")

      # Device certificates made by the vendor can now be imported and
      # authenticate, while the application cannot issue under this CA.
      {device, _} = Chains.leaf({vendor_root, vendor_key}, "/CN=device")

      {:ok, row} =
        AshPki.Certificate.import_certificate(ca.id, X509.Certificate.to_pem(device),
          authorize?: false
        )

      assert {:ok, actor} = AshPki.Plug.MTLS.authenticate(device, [])
      assert actor.certificate_id == row.id

      {_key, _csr, csr_pem} = Factories.fresh_keypair_and_csr("/CN=nope")

      assert message(AshPki.Certificate.issue(ca.id, csr_pem, authorize?: false)) =~
               "no_signing_capability"
    end

    test "an intermediate is verified against its parent" do
      {vendor_root, vendor_key} = Chains.root("/CN=Vendor Root")
      {signer, _} = Chains.intermediate({vendor_root, vendor_key}, "/CN=Vendor Signer")
      {stranger, _} = Chains.intermediate(Chains.root("/CN=Other"), "/CN=Vendor Signer")

      {:ok, root} =
        CA.register(
          "vendor-root",
          %{key_strategy: :imported, certificate_pem: X509.Certificate.to_pem(vendor_root)},
          authorize?: false
        )

      assert message(
               CA.register(
                 "stranger",
                 %{
                   key_strategy: :imported,
                   certificate_pem: X509.Certificate.to_pem(stranger),
                   parent_id: root.id
                 },
                 authorize?: false
               )
             ) =~ "certificate_not_issued_by_parent"

      {:ok, ca} =
        CA.register(
          "vendor-signer",
          %{
            key_strategy: :imported,
            certificate_pem: X509.Certificate.to_pem(signer),
            parent_id: root.id
          },
          authorize?: false
        )

      assert ca.role == :intermediate
      assert ca.parent_id == root.id
    end

    test "an intermediate without a parent row is stored as an intermediate, not a root" do
      {signer, _} = Chains.intermediate(Chains.root("/CN=Offline"), "/CN=Signer")

      {:ok, ca} =
        CA.register(
          "signer",
          %{key_strategy: :imported, certificate_pem: X509.Certificate.to_pem(signer)},
          authorize?: false
        )

      assert ca.role == :intermediate
      assert AshPki.TrustStore.trust_anchors() == []
    end

    test "an end-entity certificate is refused" do
      {device, _} = Chains.leaf(Chains.root(), "/CN=device")

      assert message(
               CA.register(
                 "not-a-ca",
                 %{key_strategy: :imported, certificate_pem: X509.Certificate.to_pem(device)},
                 authorize?: false
               )
             ) =~ "not_a_ca_certificate"
    end

    test "nothing to register is refused" do
      assert message(CA.register("empty", %{key_strategy: :imported}, authorize?: false)) =~
               "missing_key_descriptor"
    end
  end

  describe "register with :software (existing key)" do
    test "self-signs a root when only a subject is given, and it issues" do
      {:ok, descriptor} = Software.generate(type: :ec)

      {:ok, ca} =
        CA.register(
          "byo-root",
          %{key_strategy: :software, key_descriptor: descriptor, subject_dn: "/CN=BYO Root"},
          authorize?: false
        )

      assert ca.role == :root
      {_key, leaf} = Factories.issue_cert!(ca.id, "/CN=byo-leaf")

      assert {:ok, _} =
               AshPki.Plug.MTLS.authenticate(X509.Certificate.from_pem!(leaf.certificate_pem), [])
    end

    test "refuses a certificate that does not belong to the key" do
      {:ok, descriptor} = Software.generate(type: :ec)
      {other, _} = Chains.root("/CN=Other key")

      assert message(
               CA.register(
                 "byo-mismatch",
                 %{
                   key_strategy: :software,
                   key_descriptor: descriptor,
                   certificate_pem: X509.Certificate.to_pem(other)
                 },
                 authorize?: false
               )
             ) =~ "certificate_key_mismatch"
    end

    test "refuses a descriptor whose private and public halves differ" do
      {:ok, a} = Software.generate(type: :ec)
      {:ok, b} = Software.generate(type: :ec)
      lying = %{a | "public_key_pem" => b["public_key_pem"]}

      assert message(
               CA.register(
                 "byo-lying",
                 %{key_strategy: :software, key_descriptor: lying, subject_dn: "/CN=Lying"},
                 authorize?: false
               )
             ) =~ "failed to register CA"
    end
  end

  describe "CA lifecycle" do
    test "create_intermediate refuses a parent whose path length is exhausted" do
      root = Factories.fresh_root!("pl-root")
      int = Factories.fresh_intermediate!(root.id, "pl-int")

      assert message(
               CA.create_intermediate("pl-sub", int.id, "/CN=pl-sub", %{}, authorize?: false)
             ) =~ "parent_path_length_exhausted"
    end

    test "create_intermediate refuses a retired or revoked parent" do
      root = Factories.fresh_root!("retired-root")
      {:ok, _} = CA.rotate(root, authorize?: false)

      assert message(
               CA.create_intermediate("child", root.id, "/CN=child", %{}, authorize?: false)
             ) =~
               "ca_not_active"
    end

    test "revoke marks the CA revoked with a timestamp" do
      root = Factories.fresh_root!("to-revoke")
      {:ok, revoked} = CA.revoke(root, authorize?: false)

      assert revoked.status == :revoked
      assert %DateTime{} = revoked.revoked_at
    end
  end
end
