defmodule AshPki.Changes.ConsumeEnrollmentToken do
  @moduledoc false
  # Claims a token at most once. "Unused and not expired" is a filter on
  # the update itself, which a SQL data layer turns into the WHERE clause
  # of a single UPDATE: of several concurrent claims one matches the row
  # and the others match nothing (stale record).
  #
  # `Ash.DataLayer.Ets` evaluates the filter and writes the row in two
  # steps, so there the whole action additionally runs under a per-token
  # lock.
  use Ash.Resource.Change

  import Ash.Expr

  @impl true
  def change(changeset, _opts, _context) do
    changeset
    |> Ash.Changeset.filter(expr(is_nil(used_at) and valid_until > now()))
    |> Ash.Changeset.force_change_attribute(:used_at, DateTime.utc_now())
    |> serialize_on_ets()
  end

  defp serialize_on_ets(changeset) do
    if Ash.DataLayer.data_layer(changeset.resource) == Ash.DataLayer.Ets do
      Ash.Changeset.around_transaction(changeset, &locked/2)
    else
      changeset
    end
  end

  defp locked(changeset, callback) do
    lock = {{__MODULE__, changeset.resource, changeset.data.id}, self()}
    :global.trans(lock, fn -> callback.(changeset) end)
  end
end
