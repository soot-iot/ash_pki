defmodule AshPki.CertificateTest do
  use AshPki.DataCase, async: false

  setup do
    root = Factories.fresh_root!()
    intermediate = Factories.fresh_intermediate!(root.id)
    {:ok, root: root, intermediate: intermediate}
  end

  test "issue/2 produces a leaf cert that chains to the intermediate", ctx do
    {_priv, leaf} = Factories.issue_cert!(ctx.intermediate.id, "/CN=device-001")

    assert leaf.status == :active
    assert leaf.issuer_id == ctx.intermediate.id

    {:ok, leaf_cert} = X509.Certificate.from_pem(leaf.certificate_pem)
    {:ok, root_cert} = X509.Certificate.from_pem(ctx.root.certificate_pem)
    {:ok, inter_cert} = X509.Certificate.from_pem(ctx.intermediate.certificate_pem)

    chain = [
      X509.Certificate.to_der(inter_cert),
      X509.Certificate.to_der(leaf_cert)
    ]

    assert {:ok, _} =
             :public_key.pkix_path_validation(X509.Certificate.to_der(root_cert), chain, [])
  end

  test "the primary read can be paged and counted, and need not be", ctx do
    for n <- 1..5, do: Factories.issue_cert!(ctx.intermediate.id, "/CN=page-#{n}")

    query = Ash.Query.sort(AshPki.Certificate, subject_dn: :asc)

    assert length(Ash.read!(query, authorize?: false)) == 5

    page = Ash.read!(query, authorize?: false, page: [limit: 2, offset: 2, count: true])
    assert Enum.map(page.results, & &1.subject_dn) == ["/CN=page-3", "/CN=page-4"]
    assert page.count == 5
    assert page.more?
  end

  describe "issue with a :subject" do
    test "the subject replaces what the CSR asks for; key and SANs are unaffected", ctx do
      {private, _csr, csr_pem} = Factories.fresh_keypair_and_csr("/O=someone-else/CN=victim")

      {:ok, leaf} =
        AshPki.Certificate.issue(
          ctx.intermediate.id,
          csr_pem,
          %{subject: "/O=tenant-1/CN=device-1", subject_alt_names: [{:uri, "urn:x:y"}]},
          authorize?: false
        )

      cert = X509.Certificate.from_pem!(leaf.certificate_pem)
      subject = X509.Certificate.subject(cert)

      assert X509.RDNSequence.get_attr(subject, :commonName) == ["device-1"]
      assert X509.RDNSequence.get_attr(subject, :organizationName) == ["tenant-1"]
      assert leaf.subject_dn == "/O=tenant-1/CN=device-1"
      assert X509.Certificate.public_key(cert) == X509.PublicKey.derive(private)
      assert {:uniformResourceIdentifier, ~c"urn:x:y"} in AshPki.PKI.subject_alt_names(cert)
      assert {:ok, _} = AshPki.Plug.MTLS.authenticate(cert, [])
    end

    test "without one the CSR's subject is used", ctx do
      {_private, _csr, csr_pem} = Factories.fresh_keypair_and_csr("/O=from-csr/CN=dev")

      {:ok, leaf} = AshPki.Certificate.issue(ctx.intermediate.id, csr_pem, %{}, authorize?: false)
      assert leaf.subject_dn == "/O=from-csr/CN=dev"

      {:ok, leaf} =
        AshPki.Certificate.issue(ctx.intermediate.id, csr_pem, %{subject: nil}, authorize?: false)

      assert leaf.subject_dn == "/O=from-csr/CN=dev"
    end

    test "a subject that is not a distinguished name is refused", ctx do
      {_private, _csr, csr_pem} = Factories.fresh_keypair_and_csr("/CN=dev")

      for bad <- ["not a dn", "/", "/XX=nope"] do
        assert {:error, error} =
                 AshPki.Certificate.issue(ctx.intermediate.id, csr_pem, %{subject: bad},
                   authorize?: false
                 )

        assert Exception.message(error) =~ "invalid_subject"
      end
    end
  end

  test "revoke transitions status and stamps revoked_at", ctx do
    {_priv, leaf} = Factories.issue_cert!(ctx.intermediate.id, "/CN=device-002")

    {:ok, revoked} =
      AshPki.Certificate.revoke(leaf, %{reason: :key_compromise}, authorize?: false)

    assert revoked.status == :revoked
    assert revoked.revocation_reason == :key_compromise
    assert %DateTime{} = revoked.revoked_at
  end

  test "get_by_fingerprint finds known cert", ctx do
    {_priv, leaf} = Factories.issue_cert!(ctx.intermediate.id, "/CN=device-003")

    assert {:ok, found} =
             AshPki.Certificate.get_by_fingerprint(leaf.fingerprint, authorize?: false)

    assert found.id == leaf.id
    assert found.fingerprint == leaf.fingerprint
  end

  test "duplicate fingerprint when issuing same CSR twice yields two distinct rows", ctx do
    {_priv, _csr, csr_pem} = Factories.fresh_keypair_and_csr("/CN=device-dup")

    {:ok, a} = AshPki.Certificate.issue(ctx.intermediate.id, csr_pem, %{}, authorize?: false)
    {:ok, b} = AshPki.Certificate.issue(ctx.intermediate.id, csr_pem, %{}, authorize?: false)

    assert a.id != b.id
    assert a.serial != b.serial
  end
end
