defmodule AshPki.Changes.PublishCRL do
  @moduledoc false
  use Ash.Resource.Change

  require Ash.Query

  @impl true
  def change(changeset, _opts, _context) do
    ca_id = Ash.Changeset.get_argument(changeset, :ca_id)

    changeset
    |> Ash.Changeset.around_transaction(fn changeset, callback ->
      # One publish per CA at a time on this node and the nodes clustered
      # with it: the sequence number is "highest so far plus one", and
      # two publishers reading the same highest would collide.
      :global.trans({{__MODULE__, ca_id}, self()}, fn -> callback.(changeset) end)
    end)
    |> Ash.Changeset.before_action(&publish(&1, ca_id))
  end

  defp publish(changeset, ca_id) do
    next_update_in_days = Ash.Changeset.get_argument(changeset, :next_update_in_days) || 7

    crl_module = changeset.resource
    ca_module = AshPki.Resource.RevocationList.Info.pki_certificate_authority!(crl_module)
    cert_module = AshPki.Resource.RevocationList.Info.pki_certificate!(crl_module)

    actor = AshPki.Actors.system(:crl_publisher)

    with {:ok, ca} <- lock_ca(ca_module, ca_id, actor),
         {:ok, issuer_cert} <- X509.Certificate.from_pem(ca.certificate_pem),
         {:ok, revoked} <- cert_module.revoked_for_issuer(ca_id, actor: actor),
         {:ok, revoked_cas} <- revoked_subordinates(ca_module, ca_id, actor),
         strategy = AshPki.key_strategy(ca.key_strategy),
         entries = Enum.map(revoked ++ revoked_cas, &build_entry/1),
         {:ok, crl} <-
           strategy.sign_crl(ca.key_descriptor, issuer_cert, entries,
             next_update_in_days: next_update_in_days
           ) do
      sequence = next_sequence(crl_module, ca_id)

      changeset
      |> Ash.Changeset.force_change_attribute(:ca_id, ca_id)
      |> Ash.Changeset.force_change_attribute(:sequence, sequence)
      |> Ash.Changeset.force_change_attribute(:crl_pem, X509.CRL.to_pem(crl))
      |> Ash.Changeset.force_change_attribute(:this_update, X509.CRL.this_update(crl))
      |> Ash.Changeset.force_change_attribute(:next_update, X509.CRL.next_update(crl))
      |> Ash.Changeset.force_change_attribute(:status, :current)
      |> Ash.Changeset.after_action(&supersede_previous_after_insert(&1, &2, crl_module, ca_id))
    else
      {:error, reason} ->
        Ash.Changeset.add_error(changeset,
          field: :ca_id,
          message: "failed to publish CRL: #{inspect(reason)}"
        )
    end
  end

  # On a data layer with row locks (Postgres) the CA row is locked for
  # the rest of the action's transaction, which serialises publishers on
  # nodes that are not clustered too. The `(ca_id, sequence)` identity
  # remains the last line of defence everywhere.
  defp lock_ca(ca_module, ca_id, actor) do
    if Ash.DataLayer.data_layer_can?(ca_module, {:lock, :for_update}) do
      Ash.get(ca_module, ca_id, actor: actor, lock: :for_update)
    else
      Ash.get(ca_module, ca_id, actor: actor)
    end
  end

  # CA certificates issued by this CA have no `Certificate` row; a
  # revoked subordinate CA is known from its own row.
  defp revoked_subordinates(ca_module, ca_id, actor) do
    ca_module
    |> Ash.Query.filter(parent_id == ^ca_id and status == :revoked)
    |> Ash.read(actor: actor)
  end

  defp build_entry(%{serial: serial, revoked_at: revoked_at} = row) do
    extensions =
      case to_x509_reason(Map.get(row, :revocation_reason)) do
        nil -> []
        atom -> [X509.CRL.Extension.reason_code(atom)]
      end

    X509.CRL.Entry.new(String.to_integer(serial), revoked_at || DateTime.utc_now(), extensions)
  end

  # AshPki uses snake_case reason atoms; X509 / RFC 5280 enum identifiers are camelCase.
  defp to_x509_reason(nil), do: nil
  defp to_x509_reason(:unspecified), do: nil
  defp to_x509_reason(:key_compromise), do: :keyCompromise
  defp to_x509_reason(:ca_compromise), do: :cACompromise
  defp to_x509_reason(:affiliation_changed), do: :affiliationChanged
  defp to_x509_reason(:superseded), do: :superseded
  defp to_x509_reason(:cessation_of_operation), do: :cessationOfOperation
  defp to_x509_reason(:certificate_hold), do: :certificateHold
  defp to_x509_reason(:privilege_withdrawn), do: :privilegeWithdrawn
  defp to_x509_reason(:aa_compromise), do: :aACompromise

  defp next_sequence(crl_module, ca_id) do
    all = crl_module.for_ca!(ca_id, actor: AshPki.Actors.system(:crl_publisher))

    case Enum.map(all, & &1.sequence) do
      [] -> 1
      seqs -> Enum.max(seqs) + 1
    end
  end

  defp supersede_previous_after_insert(_changeset, record, crl_module, ca_id) do
    supersede_previous(crl_module, ca_id, record.id)
    {:ok, record}
  end

  defp supersede_previous(crl_module, ca_id, current_id) do
    actor = AshPki.Actors.system(:crl_publisher)
    all = crl_module.for_ca!(ca_id, actor: actor)

    Enum.each(all, fn rl ->
      if rl.id != current_id and rl.status == :current do
        crl_module.supersede!(rl, actor: actor)
      end
    end)
  end
end
