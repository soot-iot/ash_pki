defmodule AshPki.Changes.CAAttributes do
  @moduledoc false

  alias AshPki.PKI

  @doc "Write everything derived from the CA certificate onto the changeset."
  def put(changeset, cert, descriptor, role, parent_id) do
    {not_before, not_after} = PKI.validity_window(cert)

    changeset
    |> Ash.Changeset.force_change_attribute(:parent_id, parent_id)
    |> Ash.Changeset.force_change_attribute(:key_descriptor, descriptor)
    |> Ash.Changeset.force_change_attribute(:certificate_pem, X509.Certificate.to_pem(cert))
    |> Ash.Changeset.force_change_attribute(:fingerprint, PKI.fingerprint(cert))
    |> Ash.Changeset.force_change_attribute(:serial, PKI.serial_string(cert))
    |> Ash.Changeset.force_change_attribute(:subject_dn, PKI.subject_string(cert))
    |> Ash.Changeset.force_change_attribute(:not_before, not_before)
    |> Ash.Changeset.force_change_attribute(:not_after, not_after)
    |> Ash.Changeset.force_change_attribute(:role, role)
    |> Ash.Changeset.force_change_attribute(:status, :active)
  end

  @doc """
  Load the CA that is to sign a subordinate CA and check it may do so:
  it must be active and its path length constraint must leave room for a
  CA below it.
  """
  def load_parent(resource, parent_id) do
    with {:ok, parent} <- Ash.get(resource, parent_id, actor: AshPki.Actors.system(:issuer)),
         :ok <- ensure_active(parent),
         {:ok, parent_cert} <- X509.Certificate.from_pem(parent.certificate_pem),
         :ok <- ensure_may_sign_ca(parent_cert) do
      {:ok, parent, parent_cert}
    end
  end

  defp ensure_active(%{status: :active}), do: :ok
  defp ensure_active(%{status: status}), do: {:error, {:ca_not_active, status}}

  defp ensure_may_sign_ca(cert) do
    cond do
      not PKI.ca?(cert) -> {:error, :parent_is_not_a_ca}
      PKI.path_length_constraint(cert) == 0 -> {:error, :parent_path_length_exhausted}
      true -> :ok
    end
  end

  @doc """
  Template for a subordinate CA certificate: the library's `:ca` template
  with the path length constraint one below the parent's, so the limit
  set at the root holds all the way down, and the parent's CRL
  distribution point when one is configured.
  """
  def subordinate_template(parent, parent_cert) do
    path_length =
      case PKI.path_length_constraint(parent_cert) do
        nil -> 0
        n -> n - 1
      end

    X509.Certificate.Template.new(:ca,
      extensions:
        [basic_constraints: X509.Certificate.Extension.basic_constraints(true, path_length)] ++
          AshPki.crl_distribution_point_extension(parent.id)
    )
  end
end
