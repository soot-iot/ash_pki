defmodule AshPki.PKITest do
  use ExUnit.Case, async: true

  alias AshPki.PKI

  defp leaf_chain do
    root_priv = X509.PrivateKey.new_ec(:secp256r1)
    root = X509.Certificate.self_signed(root_priv, "/CN=test-root", template: :root_ca)

    inter_priv = X509.PrivateKey.new_ec(:secp256r1)
    inter_csr = X509.CSR.new(inter_priv, "/CN=test-int")

    inter =
      X509.Certificate.new(
        X509.CSR.public_key(inter_csr),
        X509.CSR.subject(inter_csr),
        root,
        root_priv,
        template: :ca,
        validity: 365
      )

    leaf_priv = X509.PrivateKey.new_ec(:secp256r1)
    leaf_csr = X509.CSR.new(leaf_priv, "/CN=leaf")

    leaf =
      X509.Certificate.new(
        X509.CSR.public_key(leaf_csr),
        X509.CSR.subject(leaf_csr),
        inter,
        inter_priv,
        template: :server,
        validity: 30
      )

    %{root: root, intermediate: inter, leaf: leaf}
  end

  test "fingerprint/1 returns a 64-char lowercase hex string" do
    %{leaf: leaf} = leaf_chain()
    fp = PKI.fingerprint(leaf)
    assert fp =~ ~r/^[0-9a-f]{64}$/
  end

  test "fingerprint_pem/1 round-trips with fingerprint/1" do
    %{leaf: leaf} = leaf_chain()
    pem = X509.Certificate.to_pem(leaf)
    assert {:ok, fp} = PKI.fingerprint_pem(pem)
    assert fp == PKI.fingerprint(leaf)
  end

  test "serial_string/1 returns a decimal string" do
    %{leaf: leaf} = leaf_chain()
    serial = PKI.serial_string(leaf)
    assert {_, ""} = Integer.parse(serial)
  end

  test "subject_string/1 renders the RDN" do
    %{leaf: leaf} = leaf_chain()
    assert PKI.subject_string(leaf) =~ "CN=leaf"
  end

  test "validity_window/1 returns DateTime tuples in ascending order" do
    %{leaf: leaf} = leaf_chain()
    {nb, na} = PKI.validity_window(leaf)
    assert %DateTime{} = nb
    assert %DateTime{} = na
    assert DateTime.compare(nb, na) == :lt
  end

  test "parse_chain/1 returns leaf-first order from a bundle" do
    %{leaf: leaf, intermediate: inter} = leaf_chain()
    bundle = X509.Certificate.to_pem(leaf) <> X509.Certificate.to_pem(inter)

    assert {:ok, [a, b]} = PKI.parse_chain(bundle)
    assert PKI.fingerprint(a) == PKI.fingerprint(leaf)
    assert PKI.fingerprint(b) == PKI.fingerprint(inter)
  end

  test "parse_chain/1 errors when no certs in the PEM" do
    assert {:error, :no_certificates} = PKI.parse_chain("garbage")
  end

  describe "verify/4" do
    alias AshPki.Test.Chains

    test "accepts a chain that anchors at any of multiple roots" do
      %{root: root1, leaf: leaf, intermediate: inter} = leaf_chain()
      %{root: root2} = leaf_chain()

      assert {:ok, [^leaf, ^inter, ^root1]} = PKI.verify(leaf, [root2, root1], [inter])
    end

    test "finds the path among unrelated and unordered intermediates" do
      root = Chains.root()
      {other_int, _} = Chains.intermediate(Chains.root("/CN=other"), "/CN=other-int")
      int1 = Chains.intermediate(root, "/CN=int1", template: :root_ca)
      int2 = Chains.intermediate(int1, "/CN=int2")
      {leaf, _} = Chains.leaf(int2)

      assert {:ok, chain} =
               PKI.verify(leaf, [elem(root, 0)], [elem(int2, 0), other_int, elem(int1, 0)])

      assert length(chain) == 4
    end

    test "rejects chains that don't anchor to any root" do
      %{root: rogue} = leaf_chain()
      %{leaf: leaf, intermediate: inter} = leaf_chain()
      assert {:error, :unknown_issuer} = PKI.verify(leaf, [rogue], [inter])
    end

    test "an intermediate is not an anchor: the path must reach a root" do
      %{root: root, leaf: leaf, intermediate: inter} = leaf_chain()
      %{root: other_root} = leaf_chain()

      # Without the real root among the anchors nothing validates, even
      # though the leaf is correctly signed by the supplied intermediate.
      assert {:error, :unknown_issuer} = PKI.verify(leaf, [other_root], [inter])
      assert {:ok, _} = PKI.verify(leaf, [root], [inter])
    end

    test "a same-named CA with a different key is not an issuer" do
      root = Chains.root("/CN=same-name")
      {impostor, _} = Chains.root("/CN=same-name")
      {leaf, _} = Chains.leaf(root)

      assert {:error, :unknown_issuer} = PKI.verify(leaf, [impostor], [])
    end

    test "returns :no_trusted_roots for empty trust list" do
      %{leaf: leaf} = leaf_chain()
      assert {:error, :no_trusted_roots} = PKI.verify(leaf, [], [])
    end

    test "rejects an expired leaf" do
      root = Chains.root()
      {leaf, _} = Chains.leaf(root, "/CN=old", validity: Chains.expired())
      assert {:error, {:bad_cert, :cert_expired}} = PKI.verify(leaf, [elem(root, 0)], [])
    end

    test "rejects a path through an expired intermediate" do
      root = Chains.root()
      int = Chains.intermediate(root, "/CN=old-int", validity: Chains.expired())
      {leaf, _} = Chains.leaf(int)

      assert {:error, {:bad_cert, :cert_expired}} =
               PKI.verify(leaf, [elem(root, 0)], [elem(int, 0)])
    end

    test "rejects an expired trust anchor" do
      root = Chains.root("/CN=old-root", validity: Chains.expired())
      {leaf, _} = Chains.leaf(root)
      assert {:error, :trust_anchor_expired} = PKI.verify(leaf, [elem(root, 0)], [])
    end

    test "rejects a certificate issued by an end-entity certificate" do
      root = Chains.root()
      not_a_ca = Chains.leaf(root, "/CN=device")
      {leaf, _} = Chains.leaf(not_a_ca, "/CN=forged")

      assert {:error, {:bad_cert, _}} =
               PKI.verify(leaf, [elem(root, 0)], [elem(not_a_ca, 0)])
    end

    test "rejects a path longer than the path length constraint allows" do
      root = Chains.root()
      # The :ca template sets pathLenConstraint 0: it may only sign leaves.
      int1 = Chains.intermediate(root, "/CN=int1")
      int2 = Chains.intermediate(int1, "/CN=int2")
      {leaf, _} = Chains.leaf(int2)

      assert {:error, {:bad_cert, :max_path_length_reached}} =
               PKI.verify(leaf, [elem(root, 0)], [elem(int1, 0), elem(int2, 0)])
    end

    test "purpose :client_auth requires clientAuth when an EKU is present" do
      root = Chains.root()
      {server_only, _} = Chains.leaf(root, "/CN=server", ext_key_usage: [:serverAuth])
      {client, _} = Chains.leaf(root, "/CN=client", ext_key_usage: [:clientAuth])
      {no_eku, _} = Chains.leaf(root, "/CN=secure-element", ext_key_usage: nil)
      anchors = [elem(root, 0)]

      assert {:error, :extended_key_usage_not_allowed} =
               PKI.verify(server_only, anchors, [], purpose: :client_auth)

      assert {:ok, _} = PKI.verify(server_only, anchors, [], purpose: :server_auth)
      assert {:ok, _} = PKI.verify(server_only, anchors, [])
      assert {:ok, _} = PKI.verify(client, anchors, [], purpose: :client_auth)
      assert {:ok, _} = PKI.verify(no_eku, anchors, [], purpose: :client_auth)
    end

    test "purpose :client_auth requires digitalSignature in the key usage" do
      root = Chains.root()
      anchors = [elem(root, 0)]

      {leaf, _} =
        Chains.leaf(root, "/CN=enc-only", key_usage: [:keyEncipherment], ext_key_usage: nil)

      assert {:error, :key_usage_not_allowed} =
               PKI.verify(leaf, anchors, [], purpose: :client_auth)

      # With a clientAuth EKU next to it, OTP already flags the contradiction.
      {leaf, _} = Chains.leaf(root, "/CN=enc-only-2", key_usage: [:keyEncipherment])
      assert {:error, {:bad_cert, _}} = PKI.verify(leaf, anchors, [], purpose: :client_auth)
    end

    test "purpose :client_auth rejects a CA certificate presented as the leaf" do
      root = Chains.root()
      {int, _} = Chains.intermediate(root)

      assert {:error, :leaf_is_ca} = PKI.verify(int, [elem(root, 0)], [], purpose: :client_auth)
    end

    test "an intermediate restricted to serverAuth cannot issue client certificates" do
      root = Chains.root()

      template = %X509.Certificate.Template{
        validity: 30,
        hash: :sha256,
        extensions: [
          basic_constraints: X509.Certificate.Extension.basic_constraints(true, 0),
          key_usage: X509.Certificate.Extension.key_usage([:keyCertSign]),
          ext_key_usage: X509.Certificate.Extension.ext_key_usage([:serverAuth]),
          subject_key_identifier: true,
          authority_key_identifier: true
        ]
      }

      int = Chains.intermediate(root, "/CN=server-only-int", template: template)
      {leaf, _} = Chains.leaf(int)

      assert {:error, :extended_key_usage_not_allowed} =
               PKI.verify(leaf, [elem(root, 0)], [elem(int, 0)], purpose: :client_auth)
    end
  end
end
