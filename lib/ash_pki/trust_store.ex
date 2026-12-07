defmodule AshPki.TrustStore do
  @moduledoc """
  Decides which certificates anchor trust and validates peer
  certificates against them.

  ## What anchors trust

    * every `CertificateAuthority` row with `role: :root` and
      `status: :active`, and
    * every certificate in the files listed under
      `config :ash_pki, :pinned_roots` (the operator explicitly marking a
      certificate as a trust anchor, e.g. an offline root that has no row).

  Intermediate CAs (`role: :intermediate`, `status: :active`) are only
  used to build the path between a leaf and an anchor. They are validated
  like any other certificate in the path and never anchor trust on their
  own. CA rows that are `:rotated` or `:revoked` take no part at all, so
  everything issued below them stops validating.

  The CA rows are read from `AshPki.certificate_authority/0`, the
  resource registered under `config :ash_pki, certificate_authority:`.
  A different resource can be named per call:

      AshPki.TrustStore.trust_anchors(certificate_authority: MyApp.CertificateAuthority)
  """

  alias AshPki.PKI

  @doc """
  Certificates of all active CAs (roots and intermediates).

  Options:

    * `:certificate_authority` - the CA resource module to read from.
      Defaults to `AshPki.certificate_authority/0`.
  """
  @spec active_cas(keyword()) :: [X509.Certificate.t()]
  def active_cas(opts \\ []) do
    opts |> load_cas() |> Enum.filter(&(&1.status == :active)) |> certs()
  end

  @doc """
  Roots pinned via configuration.

      config :ash_pki, :pinned_roots, ["/etc/ssl/extra-root.pem", ...]
  """
  @spec pinned_roots() :: [X509.Certificate.t()]
  def pinned_roots do
    Application.get_env(:ash_pki, :pinned_roots, [])
    |> Enum.flat_map(&load_pem_file/1)
  end

  defp load_pem_file(path) do
    case File.read(path) do
      {:ok, pem} ->
        pem
        |> :public_key.pem_decode()
        |> Enum.flat_map(fn
          {:Certificate, der, _} -> [:public_key.pkix_decode_cert(der, :otp)]
          _ -> []
        end)

      _ ->
        []
    end
  end

  @doc """
  The trust anchors: active root CAs plus pinned roots. Same options as
  `active_cas/1`.
  """
  @spec trust_anchors(keyword()) :: [X509.Certificate.t()]
  def trust_anchors(opts \\ []) do
    opts |> load_cas() |> anchors_from()
  end

  @doc """
  Certificates of the active intermediate CAs. These are path-building
  material, not trust anchors. Same options as `active_cas/1`.
  """
  @spec intermediates(keyword()) :: [X509.Certificate.t()]
  def intermediates(opts \\ []) do
    opts |> load_cas() |> intermediates_from()
  end

  @doc """
  Validate `leaf` as a certificate presented by a peer.

  Builds a path from the leaf through the active intermediates to a
  trust anchor and validates it with `AshPki.PKI.verify/4`.

  Options:

    * `:certificate_authority` - the CA resource module (default
      `AshPki.certificate_authority/0`).
    * `:trust_anchors` - a list of certificates, or a zero-arity function
      returning one, that replaces the default anchors (active roots plus
      pinned roots). Intermediates still come from the CA resource.
    * `:purpose` - passed to `AshPki.PKI.verify/4`; default `:client_auth`.

  Returns `{:ok, %{chain: chain, issuer: ca_row | nil}}` where `issuer`
  is the CA row that signed the leaf (`nil` when the leaf was signed
  directly by an anchor that has no row).

  Errors are those of `AshPki.PKI.verify/4`, plus:

    * `:no_trust_anchors` - nothing anchors trust.
    * `{:ca_not_active, name, status}` - the only path runs through a CA
      row that has been rotated or revoked.
  """
  @spec verify_peer(X509.Certificate.t(), keyword()) ::
          {:ok, %{chain: [X509.Certificate.t()], issuer: struct() | nil}}
          | {:error, term()}
  def verify_peer(leaf, opts \\ []) do
    rows = load_cas(opts)
    purpose = Keyword.get(opts, :purpose, :client_auth)

    {anchors, explicit?} =
      case Keyword.get(opts, :trust_anchors) do
        nil -> {anchors_from(rows), false}
        fun when is_function(fun, 0) -> {fun.(), true}
        list when is_list(list) -> {list, true}
      end

    case anchors do
      [] ->
        {:error, :no_trust_anchors}

      anchors ->
        case PKI.verify(leaf, anchors, intermediates_from(rows), purpose: purpose) do
          {:ok, chain} -> check_rows_active(chain, rows)
          {:error, :unknown_issuer} -> diagnose_inactive(leaf, anchors, rows, explicit?, purpose)
          {:error, reason} -> {:error, reason}
        end
    end
  end

  # A path through explicitly supplied anchors can still touch a CA row
  # (the anchor itself may have one). A rotated or revoked row always
  # wins over pinning.
  defp check_rows_active(chain, rows) do
    by_fingerprint = Map.new(rows, &{&1.fingerprint, &1})
    [_leaf | cas] = chain

    inactive =
      Enum.find_value(cas, fn cert ->
        case Map.get(by_fingerprint, PKI.fingerprint(cert)) do
          %{status: status} = row when status != :active -> row
          _ -> nil
        end
      end)

    case inactive do
      nil ->
        issuer = Map.get(by_fingerprint, cas |> hd() |> PKI.fingerprint())
        {:ok, %{chain: chain, issuer: issuer}}

      row ->
        {:error, {:ca_not_active, row.name, row.status}}
    end
  end

  # No path through active CAs. Retry with every row regardless of
  # status, purely to say why: if that finds a path, a rotated/revoked CA
  # is what breaks it.
  defp diagnose_inactive(leaf, anchors, rows, explicit?, purpose) do
    all_roots = if explicit?, do: [], else: rows |> Enum.filter(&(&1.role == :root)) |> certs()
    all_intermediates = rows |> Enum.filter(&(&1.role == :intermediate)) |> certs()

    with {:ok, chain} <-
           PKI.verify(leaf, anchors ++ all_roots, all_intermediates, purpose: purpose),
         {:error, {:ca_not_active, _, _}} = error <- check_rows_active(chain, rows) do
      error
    else
      _ -> {:error, :unknown_issuer}
    end
  end

  defp anchors_from(rows) do
    roots = rows |> Enum.filter(&(&1.status == :active and &1.role == :root)) |> certs()
    Enum.uniq_by(roots ++ pinned_roots(), &X509.Certificate.to_der/1)
  end

  defp intermediates_from(rows) do
    rows |> Enum.filter(&(&1.status == :active and &1.role == :intermediate)) |> certs()
  end

  # If trust-store loading fails, validation cannot proceed: let it crash
  # rather than swallowing the error and serving with an empty trust list.
  defp load_cas(opts) do
    ca_module = Keyword.get_lazy(opts, :certificate_authority, &AshPki.certificate_authority/0)
    Ash.read!(ca_module, actor: AshPki.Actors.system(:trust_loader))
  end

  defp certs(rows) do
    Enum.flat_map(rows, fn ca ->
      case X509.Certificate.from_pem(ca.certificate_pem || "") do
        {:ok, cert} -> [cert]
        _ -> []
      end
    end)
  end
end
