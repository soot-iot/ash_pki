defmodule AshPki.Plug.MTLSTest do
  use AshPki.DataCase, async: false
  import Plug.Test
  import Plug.Conn

  alias AshPki.Plug.MTLS
  alias AshPki.Test.Chains

  @header "x-client-cert"
  @proxy {10, 0, 12, 7}
  @header_mode {:enabled, @header, trusted_proxies: ["10.0.12.0/24"]}

  setup do
    root = Factories.fresh_root!("mtls-root")
    intermediate = Factories.fresh_intermediate!(root.id, "mtls-int")
    {private, leaf} = Factories.issue_cert!(intermediate.id, "/CN=mtls-test-client")

    {:ok, root: root, intermediate: intermediate, private: private, leaf: leaf}
  end

  defp pem(%{certificate_pem: pem}), do: pem
  defp pem(pem) when is_binary(pem), do: pem
  defp pem(cert), do: X509.Certificate.to_pem(cert)

  defp der(cert), do: cert |> pem() |> X509.Certificate.from_pem!() |> X509.Certificate.to_der()

  # The certificate arrives the way a TLS-terminating web server reports it.
  defp call_tls(cert, opts \\ []) do
    :get
    |> conn("/")
    |> put_peer_data(%{address: {203, 0, 113, 9}, port: 4711, ssl_cert: der(cert)})
    |> MTLS.call(MTLS.init(opts))
  end

  # The certificate arrives in a header, from `from`.
  defp call_header(cert, opts \\ [], from \\ @proxy) do
    :get
    |> conn("/")
    |> put_peer_data(%{address: from, port: 4711, ssl_cert: nil})
    |> put_req_header(@header, URI.encode(pem(cert), &URI.char_unreserved?/1))
    |> MTLS.call(MTLS.init([header_mode: @header_mode] ++ opts))
  end

  defp rejected(conn) do
    assert conn.halted
    assert conn.status == 403
    refute Map.has_key?(conn.assigns, :ash_pki_actor)
    Jason.decode!(conn.resp_body)["reason"]
  end

  describe "certificate from the TLS connection" do
    test "a known, active certificate assigns the actor", ctx do
      conn = call_tls(ctx.leaf)

      refute conn.halted
      assert %MTLS.Actor{} = actor = conn.assigns.ash_pki_actor
      assert actor.fingerprint == ctx.leaf.fingerprint
      assert actor.certificate_id == ctx.leaf.id
      assert actor.issuer_id == ctx.intermediate.id
      assert actor.subject_dn =~ "mtls-test-client"
    end

    test "no client certificate on the connection is rejected" do
      conn = :get |> conn("/") |> MTLS.call(MTLS.init([]))
      assert rejected(conn) == "no_peer_certificate"
    end

    test "a certificate header is ignored unless header mode is enabled", ctx do
      conn =
        :get
        |> conn("/")
        |> put_req_header(@header, URI.encode(ctx.leaf.certificate_pem, &URI.char_unreserved?/1))
        |> MTLS.call(MTLS.init([]))

      assert rejected(conn) == "no_peer_certificate"
    end

    test "garbage in place of the certificate is rejected" do
      conn =
        :get
        |> conn("/")
        |> put_peer_data(%{address: {127, 0, 0, 1}, port: 1, ssl_cert: "not der"})
        |> MTLS.call(MTLS.init([]))

      assert rejected(conn) == "invalid_peer_certificate"
    end
  end

  describe "leaf status" do
    test "a revoked certificate is rejected", ctx do
      {:ok, _} =
        AshPki.Certificate.revoke(ctx.leaf, %{reason: :key_compromise}, authorize?: false)

      assert rejected(call_tls(ctx.leaf)) == "certificate_revoked"

      assert rejected(call_tls(ctx.leaf, require_known_certificate: false)) ==
               "certificate_revoked"
    end

    test "an unknown certificate is rejected by default", ctx do
      :ets.delete_all_objects(AshPki.Certificate)
      assert rejected(call_tls(ctx.leaf)) == "certificate_not_on_file"
    end

    test "an unknown but chain-valid certificate passes with require_known_certificate: false",
         ctx do
      :ets.delete_all_objects(AshPki.Certificate)
      conn = call_tls(ctx.leaf, require_known_certificate: false)

      refute conn.halted
      assert conn.assigns.ash_pki_actor.certificate_id == nil
      assert conn.assigns.ash_pki_actor.issuer_id == ctx.intermediate.id
    end

    test "an unknown certificate listed on the issuer's current CRL is rejected", ctx do
      {:ok, _} = AshPki.Certificate.revoke(ctx.leaf, %{reason: :superseded}, authorize?: false)
      {:ok, _} = AshPki.RevocationList.publish(ctx.intermediate.id, authorize?: false)
      :ets.delete_all_objects(AshPki.Certificate)

      assert rejected(call_tls(ctx.leaf, require_known_certificate: false)) ==
               "certificate_revoked"
    end
  end

  describe "path validation" do
    test "certificate signed by an unknown CA is rejected" do
      rogue_root = Chains.root("/CN=rogue root")
      {leaf, _} = Chains.leaf(rogue_root, "/CN=mtls-test-client")

      assert rejected(call_tls(leaf, require_known_certificate: false)) == "unknown_issuer"
    end

    test "a self-signed certificate is rejected" do
      {rogue, _} = Chains.root("/CN=rogue")
      assert rejected(call_tls(rogue, require_known_certificate: false)) == "unknown_issuer"
    end

    test "a CA with the name of a trusted CA but another key is rejected", ctx do
      impostor = Chains.root(ctx.root.subject_dn)
      {leaf, _} = Chains.leaf(impostor)

      assert rejected(call_tls(leaf, require_known_certificate: false)) == "unknown_issuer"
    end

    test "certificate signed by a revoked intermediate is rejected", ctx do
      {:ok, _} = AshPki.CertificateAuthority.revoke(ctx.intermediate, authorize?: false)

      assert rejected(call_tls(ctx.leaf)) == "ca_not_active"
      assert rejected(call_tls(ctx.leaf, require_known_certificate: false)) == "ca_not_active"
    end

    test "certificate signed by a retired (rotated) intermediate is rejected", ctx do
      {:ok, _} = AshPki.CertificateAuthority.rotate(ctx.intermediate, authorize?: false)
      assert rejected(call_tls(ctx.leaf)) == "ca_not_active"
    end

    test "revoking the root breaks everything below it", ctx do
      {:ok, _} = AshPki.CertificateAuthority.revoke(ctx.root, authorize?: false)
      assert rejected(call_tls(ctx.leaf)) == "no_trust_anchors"

      Factories.fresh_root!("unrelated-root")
      assert rejected(call_tls(ctx.leaf)) == "ca_not_active"
    end

    test "an active intermediate does not anchor trust on its own", ctx do
      # The store only knows an intermediate; its root is neither a row
      # nor pinned. Before, every active CA was an anchor and this passed.
      orphan_root = Chains.root("/CN=offline root")
      orphan_int = Chains.intermediate(orphan_root, "/CN=orphan int")
      Chains.seed_ca!(elem(orphan_int, 0), "orphan-int")
      {leaf, _} = Chains.leaf(orphan_int)

      assert rejected(call_tls(leaf, require_known_certificate: false)) == "unknown_issuer"

      # Explicitly marking the offline root as an anchor completes the path.
      conn =
        call_tls(leaf,
          require_known_certificate: false,
          trust_anchors: [elem(orphan_root, 0)]
        )

      refute conn.halted
      assert ctx.root.id != conn.assigns.ash_pki_actor.issuer_id
    end

    test "an intermediate whose own certificate has expired is rejected", ctx do
      root_key = root_key(ctx.root)
      root_cert = X509.Certificate.from_pem!(ctx.root.certificate_pem)

      int =
        Chains.intermediate({root_cert, root_key}, "/CN=expired int", validity: Chains.expired())

      Chains.seed_ca!(elem(int, 0), "expired-int", %{parent_id: ctx.root.id})
      {leaf, _} = Chains.leaf(int)

      assert rejected(call_tls(leaf, require_known_certificate: false)) == "cert_expired"
    end

    test "an expired certificate is rejected", ctx do
      {leaf, _} = Chains.leaf(issuer(ctx.intermediate), "/CN=expired", validity: Chains.expired())
      assert rejected(call_tls(leaf, require_known_certificate: false)) == "cert_expired"
    end

    test "a server-only certificate is rejected for client authentication", ctx do
      {leaf, _} =
        Chains.leaf(issuer(ctx.intermediate), "/CN=server", ext_key_usage: [:serverAuth])

      assert rejected(call_tls(leaf, require_known_certificate: false)) ==
               "extended_key_usage_not_allowed"
    end

    test "a CA certificate presented as a client certificate is rejected", ctx do
      assert rejected(call_tls(ctx.intermediate, require_known_certificate: false)) ==
               "leaf_is_ca"
    end

    test "a certificate issued by a leaf certificate is rejected, even if the leaf sits in the CA table",
         ctx do
      device = Chains.leaf(issuer(ctx.intermediate), "/CN=compromised device")
      Chains.seed_ca!(elem(device, 0), "leaf-as-ca", %{parent_id: ctx.intermediate.id})
      {forged, _} = Chains.leaf(device, "/CN=forged")

      assert rejected(call_tls(forged, require_known_certificate: false)) in [
               "missing_basic_constraint",
               "invalid_key_usage",
               "max_path_length_reached"
             ]
    end

    test "a path exceeding an intermediate's path length constraint is rejected", ctx do
      # ctx.intermediate has pathLenConstraint 0; a CA below it is not allowed.
      sub = Chains.intermediate(issuer(ctx.intermediate), "/CN=sub int")
      Chains.seed_ca!(elem(sub, 0), "sub-int", %{parent_id: ctx.intermediate.id})
      {leaf, _} = Chains.leaf(sub)

      assert rejected(call_tls(leaf, require_known_certificate: false)) ==
               "max_path_length_reached"
    end

    test "with no CA rows at all nothing is trusted", ctx do
      :ets.delete_all_objects(AshPki.CertificateAuthority)
      assert rejected(call_tls(ctx.leaf)) == "no_trust_anchors"
    end
  end

  describe "header mode" do
    test "refuses to be configured without trusted proxies" do
      assert_raise ArgumentError, ~r/trusted_proxies/, fn ->
        MTLS.init(header_mode: {:enabled, @header})
      end

      assert_raise ArgumentError, ~r/trusted_proxies/, fn ->
        MTLS.init(header_mode: {:enabled, @header, trusted_proxies: []})
      end

      assert_raise ArgumentError, ~r/invalid :trusted_proxies entry/, fn ->
        MTLS.init(header_mode: {:enabled, @header, trusted_proxies: ["10.0.0.0/40"]})
      end
    end

    test "accepts the header from a trusted proxy", ctx do
      conn = call_header(ctx.leaf)

      refute conn.halted
      assert conn.assigns.ash_pki_actor.certificate_id == ctx.leaf.id
    end

    test "rejects a spoofed header from any other address", ctx do
      for from <- [{203, 0, 113, 9}, {10, 0, 13, 7}, {127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}] do
        assert rejected(call_header(ctx.leaf, [], from)) == "untrusted_proxy"
      end
    end

    test "conn.remote_ip (X-Forwarded-For) does not make a source trusted", ctx do
      conn =
        :get
        |> conn("/")
        |> put_peer_data(%{address: {203, 0, 113, 9}, port: 1, ssl_cert: nil})
        |> Map.put(:remote_ip, @proxy)
        |> put_req_header(@header, URI.encode(ctx.leaf.certificate_pem, &URI.char_unreserved?/1))
        |> MTLS.call(MTLS.init(header_mode: @header_mode))

      assert rejected(conn) == "untrusted_proxy"
    end

    test "a duplicated header is rejected", ctx do
      encoded = URI.encode(ctx.leaf.certificate_pem, &URI.char_unreserved?/1)

      conn =
        :get
        |> conn("/")
        |> put_peer_data(%{address: @proxy, port: 1, ssl_cert: nil})
        |> Map.update!(:req_headers, &(&1 ++ [{@header, encoded}, {@header, encoded}]))
        |> MTLS.call(MTLS.init(header_mode: @header_mode))

      assert rejected(conn) == "multiple_client_cert_headers"
    end

    test "missing or malformed header from a trusted proxy is rejected" do
      base = :get |> conn("/") |> put_peer_data(%{address: @proxy, port: 1, ssl_cert: nil})
      config = MTLS.init(header_mode: @header_mode)

      assert rejected(MTLS.call(base, config)) == "no_client_cert_header"

      assert base |> put_req_header(@header, "%zz not a pem") |> MTLS.call(config) |> rejected() ==
               "invalid_header_pem"
    end

    test "the TLS certificate of the connection is not used in header mode", ctx do
      conn =
        :get
        |> conn("/")
        |> put_peer_data(%{address: @proxy, port: 1, ssl_cert: der(ctx.leaf)})
        |> MTLS.call(MTLS.init(header_mode: @header_mode))

      assert rejected(conn) == "no_client_cert_header"
    end

    test "the same path validation applies", ctx do
      {:ok, _} = AshPki.CertificateAuthority.revoke(ctx.intermediate, authorize?: false)
      assert rejected(call_header(ctx.leaf)) == "ca_not_active"
    end

    test "IPv4-mapped IPv6 peers and IPv6 ranges match", ctx do
      opts = [header_mode: {:enabled, @header, trusted_proxies: ["10.0.12.7", "fd00::/8"]}]

      for from <- [{0, 0, 0, 0, 0, 0xFFFF, 0x0A00, 0x0C07}, {0xFD00, 0, 0, 0, 0, 0, 0, 5}] do
        conn =
          :get
          |> conn("/")
          |> put_peer_data(%{address: from, port: 1, ssl_cert: nil})
          |> put_req_header(
            @header,
            URI.encode(ctx.leaf.certificate_pem, &URI.char_unreserved?/1)
          )
          |> MTLS.call(MTLS.init(opts))

        refute conn.halted
      end
    end
  end

  describe "options" do
    test "on_failure: :assign_only records the reason and continues" do
      {rogue, _} = Chains.root("/CN=rogue")
      conn = call_tls(rogue, on_failure: :assign_only)

      refute conn.halted
      assert conn.assigns.ash_pki_mtls_error == :unknown_issuer
      refute Map.has_key?(conn.assigns, :ash_pki_actor)
    end

    test "on_failure: {:halt_with, fun} hands over the reason" do
      {rogue, _} = Chains.root("/CN=rogue")

      conn =
        call_tls(rogue,
          on_failure:
            {:halt_with, fn conn, reason -> conn |> send_resp(401, inspect(reason)) |> halt() end}
        )

      assert conn.status == 401
      assert conn.resp_body == ":unknown_issuer"
    end

    test "unknown options are refused" do
      assert_raise ArgumentError, ~r/unknown/, fn -> MTLS.init(header: "x-client-cert") end
    end
  end

  defp root_key(ca) do
    {:ok, key} = AshPki.KeyStrategy.Software.private_key(ca.key_descriptor)
    key
  end

  defp issuer(ca), do: {X509.Certificate.from_pem!(ca.certificate_pem), root_key(ca)}
end
