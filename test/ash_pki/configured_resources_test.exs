defmodule AshPki.ConfiguredResourcesTest do
  @moduledoc """
  An application registers its own resources under `config :ash_pki`
  (the installer writes that). Everything that takes an optional
  resource module must then default to the registered one, never to the
  library's ETS-backed resources, which are empty in such an application.
  """
  use ExUnit.Case, async: false

  import Plug.Test

  alias AshPki.Plug.MTLS
  alias AshPki.Test.Custom
  alias AshPki.Test.Factories

  @keys [:certificate_authority, :certificate, :revocation_list]

  setup do
    Factories.reset_ets!()

    for resource <- [Custom.CertificateAuthority, Custom.Certificate, Custom.RevocationList],
        :ets.whereis(resource) != :undefined do
      :ets.delete_all_objects(resource)
    end

    Application.put_env(:ash_pki, :certificate_authority, Custom.CertificateAuthority)
    Application.put_env(:ash_pki, :certificate, Custom.Certificate)
    Application.put_env(:ash_pki, :revocation_list, Custom.RevocationList)
    on_exit(fn -> Enum.each(@keys, &Application.delete_env(:ash_pki, &1)) end)

    {:ok, root} =
      Custom.CertificateAuthority.create_root("configured-root", "/CN=configured-root")

    {_private, _csr, csr_pem} = Factories.fresh_keypair_and_csr("/CN=configured-device")

    {:ok, leaf} =
      Custom.Certificate.issue(root.id, csr_pem, %{template: :client, validity_days: 30})

    {:ok, root: root, leaf: leaf}
  end

  defp der(%{certificate_pem: pem}),
    do: pem |> X509.Certificate.from_pem!() |> X509.Certificate.to_der()

  defp call(plug_config, leaf) do
    :get
    |> conn("/")
    |> put_peer_data(%{address: {203, 0, 113, 9}, port: 4711, ssl_cert: der(leaf)})
    |> MTLS.call(plug_config)
  end

  describe "AshPki.Plug.MTLS without a :certificate option" do
    test "authenticates against the configured Certificate resource", ctx do
      conn = call(MTLS.init([]), ctx.leaf)

      refute conn.halted
      assert conn.assigns.ash_pki_actor.certificate_id == ctx.leaf.id
      assert conn.assigns.ash_pki_actor.issuer_id == ctx.root.id
    end

    test "the resource is looked up per request, not frozen by init/1", ctx do
      # What a compile-time `plug AshPki.Plug.MTLS` gives you: init/1 ran
      # before the application's config was in place.
      Enum.each(@keys, &Application.delete_env(:ash_pki, &1))
      config = MTLS.init([])

      Application.put_env(:ash_pki, :certificate_authority, Custom.CertificateAuthority)
      Application.put_env(:ash_pki, :certificate, Custom.Certificate)

      conn = call(config, ctx.leaf)
      assert conn.assigns.ash_pki_actor.certificate_id == ctx.leaf.id
    end

    test "an explicit :certificate still wins", ctx do
      conn = call(MTLS.init(certificate: AshPki.Certificate), ctx.leaf)

      # The library's ETS resources hold nothing in this application.
      assert conn.status == 403
      assert Jason.decode!(conn.resp_body)["reason"] == "no_trust_anchors"
    end

    test "authenticate/2 follows the configuration too", ctx do
      cert = X509.Certificate.from_pem!(ctx.leaf.certificate_pem)
      assert {:ok, %MTLS.Actor{certificate_id: id}} = MTLS.authenticate(cert, [])
      assert id == ctx.leaf.id
    end
  end

  describe "AshPki.Plug.CRL without a :revocation_list option" do
    test "serves the CRL of the configured RevocationList resource", ctx do
      {:ok, _} = Custom.RevocationList.publish(ctx.root.id)

      conn = :get |> conn("/#{ctx.root.id}.pem") |> AshPki.Plug.CRL.call(AshPki.Plug.CRL.init([]))

      assert conn.status == 200
      assert {:ok, _} = X509.CRL.from_pem(conn.resp_body)
    end
  end

  describe "other defaults" do
    test "AshPki.TrustStore reads the configured CertificateAuthority", ctx do
      assert [anchor] = AshPki.TrustStore.trust_anchors()
      assert AshPki.PKI.fingerprint(anchor) == ctx.root.fingerprint
    end

    test "AshPki.Certificate.Bulk imports into the configured Certificate", ctx do
      {:ok, key} = AshPki.KeyStrategy.Software.private_key(ctx.root.key_descriptor)
      ca_cert = X509.Certificate.from_pem!(ctx.root.certificate_pem)
      device_key = X509.PrivateKey.new_ec(:secp256r1)

      device =
        device_key
        |> X509.PublicKey.derive()
        |> X509.Certificate.new("/CN=bulk-device", ca_cert, key)

      assert {:ok, %{inserted: 1, errors: []}} =
               AshPki.Certificate.Bulk.import_pem_bundle(
                 ctx.root.id,
                 X509.Certificate.to_pem(device)
               )

      assert {:ok, %{provenance: :imported}} =
               Custom.Certificate.get_by_fingerprint(AshPki.PKI.fingerprint(device))

      assert Ash.read!(AshPki.Certificate, authorize?: false) == []
    end
  end
end
