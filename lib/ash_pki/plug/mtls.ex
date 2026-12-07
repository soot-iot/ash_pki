defmodule AshPki.Plug.MTLS do
  @moduledoc """
  Authenticates the client certificate of a request against the PKI held
  in the `ash_pki` resources.

  On success `conn.assigns.ash_pki_actor` holds an
  `AshPki.Plug.MTLS.Actor` that Ash policies can reference. On failure
  the request is halted with `403` (see `:on_failure`).

  ## Where the certificate comes from

  By default the certificate is the one the client presented in the TLS
  handshake of this very connection (`Plug.Conn.get_peer_data/1`), so
  the web server itself must terminate TLS and request a client
  certificate (`verify: :verify_peer`). The TLS handshake proves that the
  client holds the private key; this plug decides whether the
  certificate is acceptable.

  When TLS is terminated by a reverse proxy, the proxy has to forward
  the certificate in a request header. A header is just bytes that
  anybody who can reach the application can send, and certificates are
  public, so header mode is only ever honoured for connections that come
  directly from a proxy address you list:

      plug AshPki.Plug.MTLS,
        header_mode: {:enabled, "x-client-cert", trusted_proxies: ["10.0.12.0/24", "::1"]}

  `trusted_proxies` is required and has no default. Entries are IP
  addresses or CIDR ranges (strings or `:inet` address tuples). The
  address compared is the TCP peer of the connection
  (`Plug.Conn.get_peer_data/1`), never `conn.remote_ip`, which other
  plugs rewrite from `X-Forwarded-For`. A request from any other address
  is rejected with `:untrusted_proxy` whether or not it carries the
  header, as is a request carrying the header more than once. In header
  mode the certificate of the TLS connection itself is not looked at.

  The header value must be the PEM certificate, URL-encoded (nginx
  `$ssl_client_escaped_cert`). The proxy must verify the client's
  possession of the private key (i.e. really terminate mutual TLS) and
  must overwrite the header on every request; this plug cannot check
  either.

  ## What is verified

  1. A certification path is built from the certificate, through the
     active intermediate CAs, to a trust anchor. Trust anchors are the
     active root CAs and the configured pinned roots; see
     `AshPki.TrustStore`. Intermediates never anchor trust.
  2. The path is validated (`AshPki.PKI.verify/4` with
     `purpose: :client_auth`): signatures, validity periods, basic
     constraints and path length, CA key usage, and that the certificate
     is an end-entity certificate usable for TLS client authentication.
  3. No CA in the path may be rotated or revoked.
  4. The certificate's row in the `Certificate` resource must be
     `:active`. A revoked or expired row is always rejected. A
     certificate without a row is rejected unless
     `require_known_certificate: false`, in which case it is checked
     against the issuing CA's current CRL instead.

  ## Options

    * `:certificate` - the `Certificate` resource module. Defaults to
      `AshPki.certificate/0`, i.e. the resource registered under
      `config :ash_pki, certificate:` (which `mix ash_pki.install`
      writes), or the library's ETS-backed `AshPki.Certificate` when
      nothing is configured. The default is looked up on every request,
      not in `init/1`, so it follows runtime configuration and does not
      depend on how the plug is initialised (Phoenix initialises plugs
      at compile time by default). The `CertificateAuthority` and
      `RevocationList` resources are found through the `pki` block of
      the `Certificate` resource.
    * `:require_known_certificate` - if `true` (default), the
      certificate must have a row in the `Certificate` resource. Set to
      `false` for endpoints that accept any certificate issued by the
      PKI.
    * `:trust_anchors` - a list of certificates, or a zero-arity
      function returning one, that replaces the default trust anchors.
    * `:on_failure` - `:halt_with_403` (default), `:assign_only` (assign
      the reason to `conn.assigns.ash_pki_mtls_error` and continue), or
      `{:halt_with, fn conn, reason -> conn end}`.
    * `:header_mode` - `:disabled` (default) or
      `{:enabled, header_name, trusted_proxies: [...]}`, see above.
  """

  @behaviour Plug

  import Bitwise

  alias AshPki.PKI

  defmodule Actor do
    @moduledoc """
    The verified peer presented to Ash policies.

    `:certificate_id` is the row id when the cert is known to AshPki, or
    `nil` for chain-valid but unknown certs. `:issuer_id` is the id of
    the CA row that signed the certificate.
    """
    defstruct [
      :certificate_id,
      :issuer_id,
      :subject_dn,
      :serial,
      :fingerprint,
      :san,
      :pem,
      :raw_cert
    ]

    @type t :: %__MODULE__{
            certificate_id: String.t() | nil,
            issuer_id: String.t() | nil,
            subject_dn: String.t(),
            serial: String.t(),
            fingerprint: String.t(),
            san: [tuple()],
            pem: binary(),
            raw_cert: term()
          }
  end

  @known_opts [
    :certificate,
    :require_known_certificate,
    :trust_anchors,
    :on_failure,
    :header_mode
  ]

  @impl true
  def init(%{__ash_pki_mtls__: true} = config), do: config

  def init(opts) when is_list(opts) do
    case Keyword.keys(opts) -- @known_opts do
      [] -> :ok
      unknown -> raise ArgumentError, "unknown AshPki.Plug.MTLS options: #{inspect(unknown)}"
    end

    %{
      __ash_pki_mtls__: true,
      certificate: Keyword.get(opts, :certificate),
      require_known?: Keyword.get(opts, :require_known_certificate, true),
      trust_anchors: Keyword.get(opts, :trust_anchors),
      on_failure: validate_on_failure(Keyword.get(opts, :on_failure, :halt_with_403)),
      source: source(Keyword.get(opts, :header_mode, :disabled))
    }
  end

  defp validate_on_failure(mode) when mode in [:halt_with_403, :assign_only], do: mode
  defp validate_on_failure({:halt_with, fun} = mode) when is_function(fun, 2), do: mode

  defp validate_on_failure(other),
    do: raise(ArgumentError, "invalid AshPki.Plug.MTLS :on_failure option: #{inspect(other)}")

  defp source(:disabled), do: :socket

  defp source({:enabled, header, header_opts}) when is_binary(header) and is_list(header_opts) do
    case Keyword.get(header_opts, :trusted_proxies) do
      [_ | _] = proxies ->
        {:header, String.downcase(header), Enum.map(proxies, &parse_proxy/1)}

      _ ->
        raise ArgumentError, header_mode_help()
    end
  end

  defp source(_other), do: raise(ArgumentError, header_mode_help())

  defp header_mode_help do
    """
    AshPki.Plug.MTLS header mode must name the proxies it trusts:

        header_mode: {:enabled, "x-client-cert", trusted_proxies: ["10.0.12.0/24"]}

    A client certificate read from a request header is only as trustworthy \
    as whoever set the header, so there is no default for :trusted_proxies.
    """
  end

  defp parse_proxy(address) when is_tuple(address), do: {address, bit_size_of(address)}

  defp parse_proxy(string) when is_binary(string) do
    {ip_string, prefix} =
      case String.split(string, "/", parts: 2) do
        [ip] -> {ip, nil}
        [ip, prefix] -> {ip, prefix}
      end

    with {:ok, address} <- :inet.parse_strict_address(String.to_charlist(ip_string)),
         bits = bit_size_of(address),
         {:ok, prefix} <- parse_prefix(prefix, bits) do
      {address, prefix}
    else
      _ -> raise ArgumentError, "invalid :trusted_proxies entry #{inspect(string)}"
    end
  end

  defp parse_proxy(other),
    do: raise(ArgumentError, "invalid :trusted_proxies entry #{inspect(other)}")

  defp parse_prefix(nil, bits), do: {:ok, bits}

  defp parse_prefix(string, bits) do
    case Integer.parse(string) do
      {prefix, ""} when prefix >= 0 and prefix <= bits -> {:ok, prefix}
      _ -> :error
    end
  end

  defp bit_size_of(address) when tuple_size(address) == 4, do: 32
  defp bit_size_of(address) when tuple_size(address) == 8, do: 128

  @impl true
  def call(conn, opts) when is_list(opts), do: call(conn, init(opts))

  def call(conn, %{__ash_pki_mtls__: true} = config) do
    with {:ok, peer_cert} <- read_peer_cert(conn, config.source),
         {:ok, actor} <- authenticate(peer_cert, config) do
      Plug.Conn.assign(conn, :ash_pki_actor, actor)
    else
      {:error, reason} -> handle_failure(conn, reason, config.on_failure)
    end
  end

  @doc """
  Run the certificate checks of this plug on an already-decoded
  certificate. Takes the same options as the plug (`:header_mode` is
  irrelevant here). Returns `{:ok, %Actor{}}` or `{:error, reason}`.

  The caller is responsible for having established that the peer holds
  the certificate's private key.
  """
  @spec authenticate(X509.Certificate.t(), keyword() | map()) ::
          {:ok, Actor.t()} | {:error, term()}
  def authenticate(peer_cert, opts) when is_list(opts), do: authenticate(peer_cert, init(opts))

  def authenticate(peer_cert, %{__ash_pki_mtls__: true} = config) do
    cert_module = config.certificate || AshPki.certificate()
    ca_module = AshPki.Resource.Certificate.Info.pki_certificate_authority!(cert_module)

    verify_opts =
      [certificate_authority: ca_module, purpose: :client_auth] ++
        if(config.trust_anchors, do: [trust_anchors: config.trust_anchors], else: [])

    with {:ok, %{issuer: issuer}} <- AshPki.TrustStore.verify_peer(peer_cert, verify_opts) do
      build_actor(cert_module, ca_module, peer_cert, issuer, config.require_known?)
    end
  end

  defp read_peer_cert(conn, :socket) do
    case Plug.Conn.get_peer_data(conn) do
      %{ssl_cert: der} when is_binary(der) -> decode_der(der)
      _ -> {:error, :no_peer_certificate}
    end
  end

  defp read_peer_cert(conn, {:header, header, proxies}) do
    %{address: address} = Plug.Conn.get_peer_data(conn)

    if trusted_proxy?(address, proxies) do
      case Plug.Conn.get_req_header(conn, header) do
        [value] -> decode_header(value)
        [] -> {:error, :no_client_cert_header}
        [_ | _] -> {:error, :multiple_client_cert_headers}
      end
    else
      {:error, :untrusted_proxy}
    end
  end

  defp decode_der(der) do
    {:ok, :public_key.pkix_decode_cert(der, :otp)}
  rescue
    _ -> {:error, :invalid_peer_certificate}
  end

  defp decode_header(value) do
    with pem when is_binary(pem) <- safe_uri_decode(value),
         {:ok, cert} <- X509.Certificate.from_pem(pem) do
      {:ok, cert}
    else
      _ -> {:error, :invalid_header_pem}
    end
  rescue
    _ -> {:error, :invalid_header_pem}
  end

  defp safe_uri_decode(value) do
    URI.decode(value)
  rescue
    _ -> nil
  end

  defp trusted_proxy?(address, proxies) do
    address = normalize_address(address)
    Enum.any?(proxies, fn {network, prefix} -> in_network?(address, network, prefix) end)
  end

  # An IPv4 peer on a dual-stack listener shows up as ::ffff:a.b.c.d.
  defp normalize_address({0, 0, 0, 0, 0, 0xFFFF, hi, lo}),
    do: {hi >>> 8, hi &&& 0xFF, lo >>> 8, lo &&& 0xFF}

  defp normalize_address(address), do: address

  defp in_network?(address, network, prefix) when tuple_size(address) == tuple_size(network) do
    bits = bit_size_of(address)
    shift = bits - prefix
    to_integer(address) >>> shift == to_integer(network) >>> shift
  end

  defp in_network?(_address, _network, _prefix), do: false

  defp to_integer(address) do
    width = if tuple_size(address) == 4, do: 8, else: 16
    address |> Tuple.to_list() |> Enum.reduce(0, fn part, acc -> acc <<< width ||| part end)
  end

  defp build_actor(cert_module, ca_module, peer, issuer, require_known?) do
    fingerprint = PKI.fingerprint(peer)

    actor = %Actor{
      certificate_id: nil,
      issuer_id: issuer && issuer.id,
      subject_dn: PKI.subject_string(peer),
      serial: PKI.serial_string(peer),
      fingerprint: fingerprint,
      san: PKI.subject_alt_names(peer),
      pem: X509.Certificate.to_pem(peer),
      raw_cert: peer
    }

    case cert_module.get_by_fingerprint(fingerprint,
           actor: AshPki.Actors.system(:mtls_resolver),
           not_found_error?: false
         ) do
      {:ok, %{status: :active} = cert} ->
        {:ok, %{actor | certificate_id: cert.id, issuer_id: cert.issuer_id}}

      {:ok, %{status: :revoked}} ->
        {:error, :certificate_revoked}

      {:ok, %{status: status}} ->
        {:error, {:certificate_not_active, status}}

      {:ok, nil} when require_known? ->
        {:error, :certificate_not_on_file}

      {:ok, nil} ->
        with :ok <- check_crl(ca_module, issuer, peer), do: {:ok, actor}

      # Any lookup failure (data layer down, policy) fails closed.
      {:error, _} ->
        {:error, :certificate_lookup_failed}
    end
  end

  # Only reached for a certificate without a row. Its revocation can
  # then only be known from the issuing CA's published CRL.
  defp check_crl(_ca_module, nil, _peer), do: :ok

  defp check_crl(ca_module, issuer, peer) do
    crl_module = AshPki.Resource.CertificateAuthority.Info.pki_revocation_list!(ca_module)

    case crl_module.current_for_ca(issuer.id,
           actor: AshPki.Actors.system(:trust_loader),
           not_found_error?: false
         ) do
      {:ok, nil} ->
        :ok

      {:ok, %{crl_pem: pem}} ->
        with {:ok, crl} <- X509.CRL.from_pem(pem),
             serial = X509.Certificate.serial(peer),
             false <- Enum.any?(X509.CRL.list(crl), &(X509.CRL.Entry.serial(&1) == serial)) do
          :ok
        else
          true -> {:error, :certificate_revoked}
          _ -> {:error, :certificate_lookup_failed}
        end

      {:error, _} ->
        {:error, :certificate_lookup_failed}
    end
  end

  defp handle_failure(conn, reason, :assign_only) do
    Plug.Conn.assign(conn, :ash_pki_mtls_error, reason)
  end

  defp handle_failure(conn, reason, :halt_with_403) do
    body = Jason.encode!(%{error: "mtls_failed", reason: reason_code(reason)})

    conn
    |> Plug.Conn.put_resp_content_type("application/json")
    |> Plug.Conn.send_resp(403, body)
    |> Plug.Conn.halt()
  end

  defp handle_failure(conn, reason, {:halt_with, fun}), do: fun.(conn, reason)

  # The response names the failure class only; details (CA names, OTP
  # error terms) stay server-side in the reason term.
  defp reason_code(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp reason_code({:bad_cert, detail}) when is_atom(detail), do: Atom.to_string(detail)
  defp reason_code({:bad_cert, _}), do: "bad_cert"
  defp reason_code(reason) when is_tuple(reason), do: reason |> elem(0) |> reason_code()
end
