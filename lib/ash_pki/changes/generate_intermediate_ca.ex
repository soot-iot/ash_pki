defmodule AshPki.Changes.GenerateIntermediateCA do
  @moduledoc false
  use Ash.Resource.Change

  alias AshPki.Changes.CAAttributes

  @impl true
  def change(changeset, _opts, _context) do
    Ash.Changeset.before_action(changeset, fn changeset ->
      strategy_name = Ash.Changeset.get_attribute(changeset, :key_strategy) || :software
      strategy = AshPki.key_strategy(strategy_name)

      parent_id = Ash.Changeset.get_argument(changeset, :parent_id)
      subject_dn = Ash.Changeset.get_argument(changeset, :subject_dn)
      validity_days = Ash.Changeset.get_argument(changeset, :validity_days) || 365 * 5

      key_opts = [
        type: Ash.Changeset.get_argument(changeset, :key_type) || :ec,
        curve: Ash.Changeset.get_argument(changeset, :curve) || :secp256r1,
        bits: Ash.Changeset.get_argument(changeset, :bits) || 2048
      ]

      with {:ok, parent, parent_cert} <- CAAttributes.load_parent(changeset.resource, parent_id),
           {:ok, descriptor} <- strategy.generate(key_opts),
           {:ok, csr} <- strategy.csr(descriptor, subject_dn, []),
           parent_strategy = AshPki.key_strategy(parent.key_strategy),
           {:ok, cert} <-
             parent_strategy.sign_csr(parent.key_descriptor, csr, parent_cert,
               template: CAAttributes.subordinate_template(parent, parent_cert),
               validity_days: validity_days
             ) do
        CAAttributes.put(changeset, cert, descriptor, :intermediate, parent_id)
      else
        {:error, reason} ->
          Ash.Changeset.add_error(changeset,
            field: :parent_id,
            message: "failed to generate intermediate CA: #{inspect(reason)}"
          )
      end
    end)
  end
end
