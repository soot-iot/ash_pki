defmodule AshPki.Changes.RegisterCA do
  @moduledoc false
  # Creates a CA row for a key the application did not generate: a key in
  # a PKCS#11 token, a vendor CA known only by its certificate
  # (`:imported`), or a software key brought from elsewhere.
  use Ash.Resource.Change

  alias AshPki.Changes.CAAttributes
  alias AshPki.PKI

  @impl true
  def change(changeset, _opts, _context) do
    Ash.Changeset.before_action(changeset, fn changeset ->
      strategy = AshPki.key_strategy(Ash.Changeset.get_attribute(changeset, :key_strategy))

      args = %{
        resource: changeset.resource,
        strategy: strategy,
        descriptor: Ash.Changeset.get_argument(changeset, :key_descriptor),
        certificate_pem: Ash.Changeset.get_argument(changeset, :certificate_pem),
        subject_dn: Ash.Changeset.get_argument(changeset, :subject_dn),
        parent_id: Ash.Changeset.get_argument(changeset, :parent_id),
        validity_days: Ash.Changeset.get_argument(changeset, :validity_days)
      }

      with {:ok, descriptor} <- descriptor(args),
           args = %{args | descriptor: descriptor},
           {:ok, cert, role} <- certificate(args),
           :ok <- check_key(strategy, descriptor, cert) do
        CAAttributes.put(changeset, cert, descriptor, role, args.parent_id)
      else
        {:error, reason} ->
          Ash.Changeset.add_error(changeset,
            field: :key_descriptor,
            message: "failed to register CA: #{inspect(reason)}"
          )
      end
    end)
  end

  # A CA known only by its certificate needs no descriptor from the
  # caller; the strategy derives one from the certificate.
  defp descriptor(%{descriptor: nil, strategy: strategy, certificate_pem: pem})
       when is_binary(pem) do
    if not strategy.can_sign?() and Code.ensure_loaded?(strategy) and
         function_exported?(strategy, :import_public, 2) do
      strategy.import_public(pem, [])
    else
      {:error, :missing_key_descriptor}
    end
  end

  defp descriptor(%{descriptor: nil}), do: {:error, :missing_key_descriptor}
  defp descriptor(%{descriptor: descriptor}), do: {:ok, stringify(descriptor)}

  defp stringify(map), do: Map.new(map, fn {k, v} -> {to_string(k), v} end)

  # An existing certificate for the key.
  defp certificate(%{certificate_pem: pem} = args) when is_binary(pem) do
    with {:ok, cert} <- decode(pem),
         true <- PKI.ca?(cert) || {:error, :not_a_ca_certificate},
         {:ok, role} <- existing_role(cert, args) do
      {:ok, cert, role}
    end
  end

  defp certificate(%{subject_dn: nil}), do: {:error, :certificate_pem_or_subject_dn_required}

  # No certificate yet and no parent: self-sign a root with the key.
  defp certificate(%{parent_id: nil} = args) do
    with {:ok, cert} <-
           args.strategy.self_sign(args.descriptor, args.subject_dn,
             template: :root_ca,
             validity_days: args.validity_days || 365 * 10
           ) do
      {:ok, cert, :root}
    end
  end

  # No certificate yet: have the parent CA sign one.
  defp certificate(args) do
    with {:ok, parent, parent_cert} <- CAAttributes.load_parent(args.resource, args.parent_id),
         {:ok, csr} <- args.strategy.csr(args.descriptor, args.subject_dn, []),
         parent_strategy = AshPki.key_strategy(parent.key_strategy),
         {:ok, cert} <-
           parent_strategy.sign_csr(parent.key_descriptor, csr, parent_cert,
             template: CAAttributes.subordinate_template(parent, parent_cert),
             validity_days: args.validity_days || 365 * 5
           ) do
      {:ok, cert, :intermediate}
    end
  end

  defp decode(pem) do
    case X509.Certificate.from_pem(pem) do
      {:ok, cert} -> {:ok, cert}
      {:error, reason} -> {:error, {:invalid_certificate_pem, reason}}
    end
  end

  defp existing_role(cert, %{parent_id: nil}) do
    cond do
      not self_signed?(cert) -> {:ok, :intermediate}
      match?({:ok, _}, PKI.verify(cert, [cert], [])) -> {:ok, :root}
      true -> {:error, :certificate_not_valid}
    end
  end

  defp existing_role(cert, %{parent_id: parent_id, resource: resource}) do
    with {:ok, _parent, parent_cert} <- CAAttributes.load_parent(resource, parent_id),
         {:ok, _} <- PKI.verify(cert, [parent_cert], []) do
      {:ok, :intermediate}
    else
      {:error, :unknown_issuer} -> {:error, :certificate_not_issued_by_parent}
      {:error, reason} -> {:error, reason}
    end
  end

  defp self_signed?(cert) do
    :public_key.pkix_is_self_signed(cert) and
      :public_key.pkix_verify(X509.Certificate.to_der(cert), X509.Certificate.public_key(cert))
  rescue
    _ -> false
  end

  # The descriptor must describe the certificate's key, and a signing
  # strategy must actually be able to sign with it right now.
  defp check_key(strategy, descriptor, cert) do
    cert_key = X509.Certificate.public_key(cert)

    with {:ok, descriptor_key} <- strategy.public_key(descriptor),
         true <- same_key?(descriptor_key, cert_key) || {:error, :certificate_key_mismatch} do
      if strategy.can_sign?(), do: proof_of_possession(strategy, descriptor, cert_key), else: :ok
    end
  end

  defp same_key?(a, b), do: X509.PublicKey.to_der(a) == X509.PublicKey.to_der(b)

  defp proof_of_possession(strategy, descriptor, public_key) do
    challenge = :crypto.strong_rand_bytes(32)

    with {:ok, signature} <- strategy.sign(descriptor, challenge, []),
         true <- :public_key.verify(challenge, :sha256, signature, public_key) do
      :ok
    else
      false -> {:error, :key_does_not_match_public_key}
      {:error, reason} -> {:error, {:cannot_sign_with_key, reason}}
    end
  end
end
