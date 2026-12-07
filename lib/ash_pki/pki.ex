defmodule AshPki.PKI do
  @moduledoc """
  Pure helpers for X.509 certificate inspection and trust chain assembly.

  Resource actions and the mTLS plug share these primitives so encoding
  decisions (PEM vs DER, hex vs colon-separated fingerprint, etc.) live in
  one place.
  """

  @typedoc "PEM-encoded certificate string"
  @type pem :: binary()

  @doc """
  Hex-encoded SHA-256 fingerprint of a certificate's DER form (lowercase).
  """
  @spec fingerprint(X509.Certificate.t()) :: String.t()
  def fingerprint(otp_cert) do
    otp_cert
    |> X509.Certificate.to_der()
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode16(case: :lower)
  end

  @spec fingerprint_pem(pem()) :: {:ok, String.t()} | {:error, term()}
  def fingerprint_pem(pem) do
    with {:ok, cert} <- X509.Certificate.from_pem(pem) do
      {:ok, fingerprint(cert)}
    end
  end

  @doc "Decimal-string serial number of an OTPCertificate."
  @spec serial_string(X509.Certificate.t()) :: String.t()
  def serial_string(otp_cert) do
    otp_cert |> X509.Certificate.serial() |> Integer.to_string()
  end

  @doc """
  Stringify the subject RDN of a certificate as `/C=US/O=ACME/CN=...`.
  """
  @spec subject_string(X509.Certificate.t()) :: String.t()
  def subject_string(otp_cert) do
    otp_cert
    |> X509.Certificate.subject()
    |> X509.RDNSequence.to_string()
  end

  @doc """
  Join PEM blocks into one bundle.

  Every block ends up terminated by exactly one newline, whatever
  whitespace it came with. A PEM read back from a string attribute has
  lost its trailing newline, and two such blocks glued together put
  `-----END CERTIFICATE-----` and `-----BEGIN CERTIFICATE-----` on one
  line, after which TLS libraries read the first certificate only.
  """
  @spec join_pems([pem()]) :: pem()
  def join_pems(pems) when is_list(pems) do
    Enum.map_join(pems, &(String.trim(&1) <> "\n"))
  end

  @doc """
  Parse a PEM bundle and return the leaf followed by intermediates and root,
  in the order they appear in the bundle.
  """
  @spec parse_chain(pem()) :: {:ok, [X509.Certificate.t()]} | {:error, term()}
  def parse_chain(pem) do
    pem
    |> :public_key.pem_decode()
    |> Enum.filter(fn
      {:Certificate, _der, _} -> true
      _ -> false
    end)
    |> case do
      [] ->
        {:error, :no_certificates}

      entries ->
        certs =
          Enum.map(entries, fn {:Certificate, der, _} ->
            :public_key.pkix_decode_cert(der, :otp)
          end)

        {:ok, certs}
    end
  end

  @doc """
  Extract Subject Alternative Names (DNS, URI, IP, email) from a cert.
  """
  @spec subject_alt_names(X509.Certificate.t()) :: [tuple()]
  def subject_alt_names(otp_cert) do
    case X509.Certificate.extension(otp_cert, :subject_alt_name) do
      nil ->
        []

      ext ->
        # Extension record { Extension, oid, critical, value }
        # value for SAN is the list of tuples already
        extract_san_value(ext)
    end
  end

  defp extract_san_value(ext) do
    # ext is the OTP record Extension with extnValue as a list of tuples
    # { :Extension, oid, critical, value }
    case ext do
      {:Extension, _oid, _critical, value} when is_list(value) -> value
      {:Extension, _oid, _critical, _other} -> []
      _ -> []
    end
  end

  @doc """
  Validity tuple as `{not_before :: DateTime.t(), not_after :: DateTime.t()}`.
  """
  @spec validity_window(X509.Certificate.t()) :: {DateTime.t(), DateTime.t()}
  def validity_window(otp_cert) do
    validity = X509.Certificate.validity(otp_cert)

    # Validity is the OTP record { :Validity, not_before, not_after }
    case validity do
      {:Validity, not_before, not_after} ->
        {parse_validity_time(not_before), parse_validity_time(not_after)}
    end
  end

  defp parse_validity_time({:utcTime, charlist}), do: from_asn1_time(charlist, :utc)
  defp parse_validity_time({:generalTime, charlist}), do: from_asn1_time(charlist, :general)

  defp from_asn1_time(charlist, kind) do
    str = List.to_string(charlist)

    case kind do
      :utc ->
        # YYMMDDHHMMSSZ
        <<yy::binary-size(2), mm::binary-size(2), dd::binary-size(2), h::binary-size(2),
          mi::binary-size(2), s::binary-size(2), _::binary>> = str

        year =
          case String.to_integer(yy) do
            n when n >= 50 -> 1900 + n
            n -> 2000 + n
          end

        {:ok, dt, _} =
          DateTime.from_iso8601("#{year}-#{mm}-#{dd}T#{h}:#{mi}:#{s}Z")

        dt

      :general ->
        # YYYYMMDDHHMMSSZ
        <<yyyy::binary-size(4), mm::binary-size(2), dd::binary-size(2), h::binary-size(2),
          mi::binary-size(2), s::binary-size(2), _::binary>> = str

        {:ok, dt, _} =
          DateTime.from_iso8601("#{yyyy}-#{mm}-#{dd}T#{h}:#{mi}:#{s}Z")

        dt
    end
  end

  @max_path_length 8

  @typedoc """
  Why path validation failed.

    * `:no_trusted_roots` - the anchor list was empty.
    * `:unknown_issuer` - no chain from the leaf to any anchor could be
      built out of the given intermediates.
    * `{:bad_cert, reason}` - a chain was built but RFC 5280 validation
      rejected it (`:cert_expired`, `:invalid_signature`,
      `:missing_basic_constraint`, `:invalid_key_usage`,
      `:max_path_length_reached`, ...).
    * `:trust_anchor_expired` - the anchor itself is outside its validity
      period.
    * `:leaf_is_ca` - the end-entity certificate is a CA certificate.
    * `:key_usage_not_allowed` / `:extended_key_usage_not_allowed` - a
      certificate in the path is not permitted for the requested purpose.
  """
  @type verify_error ::
          :no_trusted_roots
          | :unknown_issuer
          | :trust_anchor_expired
          | :leaf_is_ca
          | :key_usage_not_allowed
          | :extended_key_usage_not_allowed
          | {:bad_cert, term()}

  @doc """
  Build and validate a certification path from `leaf` to one of
  `trust_anchors`.

  Only certificates in `trust_anchors` terminate a path. Certificates in
  `intermediates` are used to build the path and are validated like any
  other certificate in it; they never anchor trust on their own.

  Checked for every certificate below the anchor (RFC 5280 path
  validation through `:public_key.pkix_path_validation/3`): signature,
  validity period, issuer/subject chaining, basic constraints and path
  length for CA certificates, `keyCertSign` on CA certificates, name
  constraints, and unhandled critical extensions. In addition the anchor
  must be inside its own validity period.

  Options:

    * `:purpose` - `:any` (default), `:client_auth` or `:server_auth`.
      For the two TLS purposes the leaf must not be a CA certificate, its
      key usage (when present) must include `digitalSignature`, and every
      certificate below the anchor that carries an extended key usage
      extension must list the purpose (or `anyExtendedKeyUsage`). A
      certificate without the extension is unrestricted, per RFC 5280.

  Returns `{:ok, chain}` (leaf first, anchor last) or `{:error, reason}`
  with a `t:verify_error/0`.
  """
  @spec verify(X509.Certificate.t(), [X509.Certificate.t()], [X509.Certificate.t()], keyword()) ::
          {:ok, [X509.Certificate.t()]} | {:error, verify_error()}
  def verify(leaf, trust_anchors, intermediates \\ [], opts \\ [])

  def verify(_leaf, [], _intermediates, _opts), do: {:error, :no_trusted_roots}

  def verify(leaf, trust_anchors, intermediates, opts) do
    purpose = Keyword.get(opts, :purpose, :any)

    ctx = %{
      anchors: Enum.uniq_by(trust_anchors, &X509.Certificate.to_der/1),
      intermediates: Enum.uniq_by(intermediates, &X509.Certificate.to_der/1),
      purpose: purpose
    }

    case search(leaf, [leaf], ctx) do
      {:ok, chain} -> {:ok, chain}
      {:error, nil} -> {:error, :unknown_issuer}
      {:error, reason} -> {:error, reason}
    end
  end

  # Depth-first search for a path. `below` holds the certificates below
  # the candidate issuer, topmost first. Returns the first path that
  # validates, otherwise the error of the last complete path tried (nil
  # when no path reached an anchor).
  defp search(cert, below, ctx) do
    anchor_result =
      ctx.anchors
      |> Enum.filter(&issued_by?(cert, &1))
      |> try_candidates(nil, fn anchor -> validate_path(anchor, below, ctx) end)

    with {:error, anchor_error} <- anchor_result do
      search_intermediates(cert, below, anchor_error, ctx)
    end
  end

  defp search_intermediates(_cert, below, error, _ctx) when length(below) >= @max_path_length,
    do: {:error, error}

  defp search_intermediates(cert, below, error, ctx) do
    ctx.intermediates
    |> Enum.filter(&(&1 not in below and issued_by?(cert, &1)))
    |> try_candidates(error, fn ca -> search(ca, [ca | below], ctx) end)
  end

  defp try_candidates(candidates, initial_error, fun) do
    Enum.reduce_while(candidates, {:error, initial_error}, fn candidate, {:error, last} ->
      case fun.(candidate) do
        {:ok, chain} -> {:halt, {:ok, chain}}
        {:error, nil} -> {:cont, {:error, last}}
        {:error, reason} -> {:cont, {:error, reason}}
      end
    end)
  end

  defp issued_by?(cert, issuer) do
    :public_key.pkix_is_issuer(cert, issuer) and
      :public_key.pkix_verify(X509.Certificate.to_der(cert), X509.Certificate.public_key(issuer))
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp validate_path(anchor, below, ctx) do
    ders = Enum.map(below, &X509.Certificate.to_der/1)

    # Extended key usage is checked by `check_purpose/2`; telling OTP the
    # extension is handled keeps a critical EKU from being reported as an
    # unknown critical extension.
    verify_fun = fn
      _cert, {:bad_cert, _} = reason, _state -> {:fail, reason}
      _cert, {:extension, {:Extension, {2, 5, 29, 37}, _, _}}, state -> {:valid, state}
      _cert, {:extension, _}, state -> {:unknown, state}
      _cert, _valid, state -> {:valid, state}
    end

    with :ok <- check_anchor_validity(anchor),
         {:ok, _} <-
           :public_key.pkix_path_validation(X509.Certificate.to_der(anchor), ders,
             verify_fun: {verify_fun, []}
           ),
         :ok <- check_purpose(below, ctx.purpose) do
      {:ok, Enum.reverse(below) ++ [anchor]}
    end
  end

  defp check_anchor_validity(anchor) do
    {not_before, not_after} = validity_window(anchor)
    now = DateTime.utc_now()

    if DateTime.compare(now, not_before) != :lt and DateTime.compare(now, not_after) != :gt do
      :ok
    else
      {:error, :trust_anchor_expired}
    end
  end

  defp check_purpose(_below, :any), do: :ok

  defp check_purpose(below, purpose) when purpose in [:client_auth, :server_auth] do
    leaf = List.last(below)

    cond do
      ca?(leaf) -> {:error, :leaf_is_ca}
      not digital_signature?(leaf) -> {:error, :key_usage_not_allowed}
      not Enum.all?(below, &eku_allows?(&1, purpose)) -> {:error, :extended_key_usage_not_allowed}
      true -> :ok
    end
  end

  @doc "Whether the certificate asserts `cA: true` in its basic constraints."
  @spec ca?(X509.Certificate.t()) :: boolean()
  def ca?(otp_cert) do
    case X509.Certificate.extension(otp_cert, :basic_constraints) do
      {:Extension, _, _, {:BasicConstraints, true, _}} -> true
      _ -> false
    end
  end

  @doc """
  The `pathLenConstraint` of a CA certificate: an integer, or `nil` when
  the certificate has no limit (or is not a CA certificate).
  """
  @spec path_length_constraint(X509.Certificate.t()) :: non_neg_integer() | nil
  def path_length_constraint(otp_cert) do
    case X509.Certificate.extension(otp_cert, :basic_constraints) do
      {:Extension, _, _, {:BasicConstraints, true, len}} when is_integer(len) -> len
      _ -> nil
    end
  end

  defp digital_signature?(cert) do
    case X509.Certificate.extension(cert, :key_usage) do
      nil -> true
      {:Extension, _, _, usages} when is_list(usages) -> :digitalSignature in usages
      _ -> false
    end
  end

  @eku_oids %{
    client_auth: {1, 3, 6, 1, 5, 5, 7, 3, 2},
    server_auth: {1, 3, 6, 1, 5, 5, 7, 3, 1}
  }
  @any_eku {2, 5, 29, 37, 0}

  defp eku_allows?(cert, purpose) do
    case X509.Certificate.extension(cert, :ext_key_usage) do
      nil ->
        true

      {:Extension, _, _, oids} when is_list(oids) ->
        @eku_oids[purpose] in oids or @any_eku in oids

      _ ->
        false
    end
  end
end
