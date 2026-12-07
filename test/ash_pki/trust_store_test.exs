defmodule AshPki.TrustStoreTest do
  use AshPki.DataCase, async: false

  alias AshPki.TrustStore

  setup do
    on_exit(fn -> Application.delete_env(:ash_pki, :pinned_roots) end)
    :ok
  end

  test "active_cas/0 returns OTPCertificates for every active CA" do
    a = Factories.fresh_root!("active-a")
    b = Factories.fresh_root!("active-b")

    fps =
      TrustStore.active_cas()
      |> Enum.map(&AshPki.PKI.fingerprint/1)
      |> Enum.sort()

    assert Enum.sort([a.fingerprint, b.fingerprint]) == fps
  end

  test "active_cas/0 skips rotated CAs" do
    a = Factories.fresh_root!("still-active")
    rotated = Factories.fresh_root!("rotating")
    {:ok, _} = AshPki.CertificateAuthority.rotate(rotated, authorize?: false)

    fps = Enum.map(TrustStore.active_cas(), &AshPki.PKI.fingerprint/1)
    assert a.fingerprint in fps
    refute rotated.fingerprint in fps
  end

  test "pinned_roots/0 reads PEM certificates from configured files" do
    pinned = Factories.fresh_root!("pinned-only")

    path =
      Path.join(System.tmp_dir!(), "trust-store-test-#{:erlang.unique_integer([:positive])}.pem")

    File.write!(path, pinned.certificate_pem)

    Application.put_env(:ash_pki, :pinned_roots, [path])

    fps = Enum.map(TrustStore.pinned_roots(), &AshPki.PKI.fingerprint/1)
    assert pinned.fingerprint in fps
  after
    Application.delete_env(:ash_pki, :pinned_roots)
  end

  test "pinned_roots/0 silently skips missing files" do
    Application.put_env(:ash_pki, :pinned_roots, ["/nonexistent/path.pem"])
    assert TrustStore.pinned_roots() == []
  end

  test "trust_anchors/0 dedupes between active CAs and pinned roots" do
    ca = Factories.fresh_root!("dedupe")
    path = Path.join(System.tmp_dir!(), "trust-dedupe-#{:erlang.unique_integer([:positive])}.pem")
    File.write!(path, ca.certificate_pem)

    Application.put_env(:ash_pki, :pinned_roots, [path])

    anchors = TrustStore.trust_anchors()

    fps = Enum.map(anchors, &AshPki.PKI.fingerprint/1)
    assert Enum.count(fps, &(&1 == ca.fingerprint)) == 1
  after
    Application.delete_env(:ash_pki, :pinned_roots)
  end
end

defmodule AshPki.TrustStoreVerifyTest do
  use AshPki.DataCase, async: false

  alias AshPki.Test.Chains
  alias AshPki.TrustStore

  setup do
    root = Factories.fresh_root!("ts-root")
    intermediate = Factories.fresh_intermediate!(root.id, "ts-int")
    {_key, leaf} = Factories.issue_cert!(intermediate.id, "/CN=ts-leaf")
    on_exit(fn -> Application.delete_env(:ash_pki, :pinned_roots) end)

    {:ok,
     root: root,
     intermediate: intermediate,
     leaf: X509.Certificate.from_pem!(leaf.certificate_pem)}
  end

  test "trust_anchors/1 holds active roots only; intermediates/1 holds the rest", ctx do
    assert [ctx.root.fingerprint] ==
             Enum.map(TrustStore.trust_anchors(), &AshPki.PKI.fingerprint/1)

    assert [ctx.intermediate.fingerprint] ==
             Enum.map(TrustStore.intermediates(), &AshPki.PKI.fingerprint/1)
  end

  test "verify_peer/2 returns the chain and the issuing CA row", ctx do
    assert {:ok, %{chain: [_, _, _], issuer: issuer}} = TrustStore.verify_peer(ctx.leaf)
    assert issuer.id == ctx.intermediate.id
  end

  test "a pinned root anchors an intermediate whose root has no row" do
    offline_root = Chains.root("/CN=offline")
    int = Chains.intermediate(offline_root, "/CN=online issuing")
    Chains.seed_ca!(elem(int, 0), "online-issuing")
    {leaf, _} = Chains.leaf(int)

    assert {:error, :unknown_issuer} = TrustStore.verify_peer(leaf)

    path = Path.join(System.tmp_dir!(), "pinned-#{System.unique_integer([:positive])}.pem")
    File.write!(path, X509.Certificate.to_pem(elem(offline_root, 0)))
    on_exit(fn -> File.rm(path) end)
    Application.put_env(:ash_pki, :pinned_roots, [path])

    assert {:ok, %{issuer: %{name: "online-issuing"}}} = TrustStore.verify_peer(leaf)
  end

  test "pinning a certificate does not override its row being revoked", ctx do
    {:ok, _} = AshPki.CertificateAuthority.revoke(ctx.intermediate, authorize?: false)
    pinned = X509.Certificate.from_pem!(ctx.intermediate.certificate_pem)

    assert {:error, {:ca_not_active, "ts-int", :revoked}} =
             TrustStore.verify_peer(ctx.leaf, trust_anchors: [pinned])
  end

  test "an empty explicit anchor list trusts nothing", ctx do
    assert {:error, :no_trust_anchors} =
             TrustStore.verify_peer(ctx.leaf, trust_anchors: fn -> [] end)
  end
end
