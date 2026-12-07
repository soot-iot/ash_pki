defmodule AshPki.Plug.CRL do
  @moduledoc """
  Serves the current certificate revocation list of each CA.

  Mount it wherever relying parties can reach it without a client
  certificate (CRLs are public, signed documents):

      forward "/crl", to: AshPki.Plug.CRL

  It answers

    * `GET /crl/<ca id>.crl` with the DER CRL (`application/pkix-crl`),
      the form RFC 5280 expects at a CRL distribution point, and
    * `GET /crl/<ca id>.pem` with the same CRL in PEM,

  for the row `RevocationList.current_for_ca/1` returns, and `404` when
  the CA has not published one. A CRL only exists once
  `RevocationList.publish/1` has run for the CA; revoking a certificate
  does not publish by itself, so publish after revoking and on a
  schedule shorter than `next_update_in_days`.

  To have issued certificates point here, configure the public URL this
  plug is mounted at:

      config :ash_pki, crl_base_url: "https://pki.example.com/crl"

  See `AshPki.crl_distribution_point/1`.

  ## Options

    * `:revocation_list` - the `RevocationList` resource module.
      Defaults to `AshPki.revocation_list/0`, resolved per request.
  """

  @behaviour Plug

  import Plug.Conn

  @impl true
  def init(opts), do: Keyword.take(opts, [:revocation_list])

  @impl true
  def call(%Plug.Conn{method: method, path_info: [file]} = conn, opts)
      when method in ["GET", "HEAD"] do
    with {:ok, ca_id, format} <- parse(file),
         {:ok, row} <- current(opts, ca_id),
         {:ok, body} <- encode(row, format) do
      conn
      |> put_resp_header("cache-control", "public, max-age=#{max_age(row)}, must-revalidate")
      |> respond(format, body)
      |> halt()
    else
      _ -> not_found(conn)
    end
  end

  def call(%Plug.Conn{path_info: [_file]} = conn, _opts) do
    conn |> put_resp_header("allow", "GET, HEAD") |> send_resp(405, "") |> halt()
  end

  def call(conn, _opts), do: not_found(conn)

  defp not_found(conn), do: conn |> send_resp(404, "") |> halt()

  defp parse(file) do
    with [id, extension] when extension in ["crl", "pem"] <- String.split(file, ".", parts: 2),
         {:ok, ca_id} <- Ash.Type.cast_input(Ash.Type.UUID, id, []) do
      {:ok, ca_id, extension}
    else
      _ -> :error
    end
  end

  defp current(opts, ca_id) do
    module = Keyword.get_lazy(opts, :revocation_list, &AshPki.revocation_list/0)

    case module.current_for_ca(ca_id,
           actor: AshPki.Actors.system(:crl_publisher),
           not_found_error?: false
         ) do
      {:ok, %{crl_pem: pem} = row} when is_binary(pem) -> {:ok, row}
      _ -> :error
    end
  end

  defp encode(row, "pem"), do: {:ok, row.crl_pem}

  defp encode(row, "crl") do
    with {:ok, crl} <- X509.CRL.from_pem(row.crl_pem), do: {:ok, X509.CRL.to_der(crl)}
  end

  defp respond(conn, "crl", der) do
    conn |> put_resp_content_type("application/pkix-crl", nil) |> send_resp(200, der)
  end

  defp respond(conn, "pem", pem) do
    conn |> put_resp_content_type("application/x-pem-file", nil) |> send_resp(200, pem)
  end

  # Caches may keep the CRL until it is due for replacement, but never
  # longer than an hour, so a freshly published list gets out quickly.
  defp max_age(%{next_update: %DateTime{} = next_update}) do
    next_update |> DateTime.diff(DateTime.utc_now()) |> max(0) |> min(3600)
  end

  defp max_age(_row), do: 0
end
