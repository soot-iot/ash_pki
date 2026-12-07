defmodule AshPki.Plug.MTLSOverTLSTest do
  @moduledoc """
  The plug behind a real TLS listener (Bandit): the client certificate
  comes out of an actual handshake, not out of a test conn.

  The listener is deliberately more permissive than the PKI (it also
  accepts a CA the application does not know), so that requests reach
  the plug and its verdict is what is under test.
  """
  use AshPki.DataCase, async: false

  alias AshPki.Test.Chains

  defmodule Endpoint do
    @moduledoc false
    use Plug.Builder

    plug(AshPki.Plug.MTLS)

    plug(:whoami)

    def whoami(conn, _opts) do
      Plug.Conn.send_resp(conn, 200, conn.assigns.ash_pki_actor.subject_dn)
    end
  end

  setup do
    root = Factories.fresh_root!("tls-root")
    intermediate = Factories.fresh_intermediate!(root.id, "tls-int")
    {device_key, device} = Factories.issue_cert!(intermediate.id, "/CN=tls-device")

    {server_key, _csr, server_csr} = Factories.fresh_keypair_and_csr("/CN=localhost")

    {:ok, server} =
      AshPki.Certificate.issue(
        intermediate.id,
        server_csr,
        %{template: :server, subject_alt_names: ["localhost"]},
        authorize?: false
      )

    stranger_root = Chains.root("/CN=stranger root")
    {stranger, stranger_key} = Chains.leaf(stranger_root, "/CN=stranger")

    {:ok, pid} =
      Bandit.start_link(
        plug: Endpoint,
        scheme: :https,
        ip: {127, 0, 0, 1},
        port: 0,
        startup_log: false,
        thousand_island_options: [
          transport_options: [
            cert: der(server),
            key: {:ECPrivateKey, X509.PrivateKey.to_der(server_key)},
            verify: :verify_peer,
            fail_if_no_peer_cert: false,
            cacerts: [der(root), der(intermediate), der(elem(stranger_root, 0))]
          ]
        ]
      )

    on_exit(fn ->
      try do
        Supervisor.stop(pid)
      catch
        :exit, _ -> :ok
      end
    end)

    {:ok, {_ip, port}} = ThousandIsland.listener_info(pid)

    {:ok,
     port: port,
     root: root,
     intermediate: intermediate,
     device: device,
     device_key: device_key,
     stranger: stranger,
     stranger_key: stranger_key}
  end

  defp der(%{certificate_pem: pem}),
    do: pem |> X509.Certificate.from_pem!() |> X509.Certificate.to_der()

  defp der(cert), do: X509.Certificate.to_der(cert)

  # One HTTPS request, optionally with a client certificate and extra
  # headers. Returns `{status, body}`.
  defp request(ctx, client, headers \\ []) do
    client_opts =
      case client do
        nil -> []
        {cert, key} -> [cert: der(cert), key: {:ECPrivateKey, X509.PrivateKey.to_der(key)}]
      end

    {:ok, socket} =
      :ssl.connect(
        ~c"localhost",
        ctx.port,
        [
          :binary,
          active: false,
          verify: :verify_peer,
          cacerts: [der(ctx.root)],
          server_name_indication: ~c"localhost"
        ] ++ client_opts,
        5_000
      )

    extra = Enum.map_join(headers, fn {name, value} -> "#{name}: #{value}\r\n" end)

    :ok =
      :ssl.send(socket, "GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n#{extra}\r\n")

    response = read_all(socket, "")
    :ssl.close(socket)

    [head, body] = String.split(response, "\r\n\r\n", parts: 2)
    ["HTTP/1.1 " <> status | _] = String.split(head, "\r\n")
    {status |> String.slice(0, 3) |> String.to_integer(), body}
  end

  defp read_all(socket, acc) do
    case :ssl.recv(socket, 0, 5_000) do
      {:ok, data} -> read_all(socket, acc <> data)
      {:error, _closed} -> acc
    end
  end

  defp reason(body), do: Jason.decode!(body)["reason"]

  test "a device certificate issued by the PKI authenticates over a real handshake", ctx do
    assert {200, subject} = request(ctx, {ctx.device, ctx.device_key})
    assert subject =~ "tls-device"
  end

  test "no client certificate is rejected by the plug", ctx do
    assert {403, body} = request(ctx, nil)
    assert reason(body) == "no_peer_certificate"
  end

  test "a certificate header sent over the connection is not believed", ctx do
    header = URI.encode(ctx.device.certificate_pem, &URI.char_unreserved?/1)

    assert {403, body} = request(ctx, nil, [{"x-client-cert", header}])
    assert reason(body) == "no_peer_certificate"
  end

  test "a certificate the TLS listener accepts but the PKI does not know is rejected", ctx do
    assert {403, body} = request(ctx, {ctx.stranger, ctx.stranger_key})
    assert reason(body) == "unknown_issuer"
  end

  test "a revoked certificate still completes the handshake but is rejected by the plug", ctx do
    {:ok, _} =
      AshPki.Certificate.revoke(ctx.device, %{reason: :key_compromise}, authorize?: false)

    assert {403, body} = request(ctx, {ctx.device, ctx.device_key})
    assert reason(body) == "certificate_revoked"
  end

  test "revoking the issuing CA rejects its certificates on the next request", ctx do
    assert {200, _} = request(ctx, {ctx.device, ctx.device_key})
    {:ok, _} = AshPki.CertificateAuthority.revoke(ctx.intermediate, authorize?: false)

    assert {403, body} = request(ctx, {ctx.device, ctx.device_key})
    assert reason(body) == "ca_not_active"
  end
end
