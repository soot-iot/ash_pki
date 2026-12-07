defmodule AshPki.Actors do
  @moduledoc """
  Actor factory for `ash_pki`.

  Two actor kinds flow into AshPki policy evaluation:

    * `System` — an internal subsystem with no end-user, scoped by a
      `:part` atom (`:issuer`, `:crl_publisher`, `:trust_loader`,
      `:mtls_resolver`, `:enroller`). Library code that previously passed
      `authorize?: false` now passes a `System` actor so policies can
      reason about which subsystem is acting.

    * Caller-supplied actors (User, Device, etc.) — operator code
      passes its own actor for user-initiated operations like
      `Certificate.issue/3` from an admin UI.

  See [POLICY-SPEC](https://github.com/soot-iot/soot/blob/main/docs/POLICY-SPEC.md)
  in the `soot` repository for the cross-library actor contract. Operator apps generate their own `MyApp.Actors` which
  re-exports the `system/1,2` and adds project-specific actors.
  """

  alias AshPki.Actors.System

  @type system_part :: System.part()

  @doc "Build a `System` actor for an internal subsystem."
  @spec system(system_part()) :: System.t()
  def system(part) when is_atom(part), do: %System{part: part}

  @spec system(system_part(), keyword() | binary() | nil) :: System.t()
  def system(part, tenant_id) when is_atom(part) and is_binary(tenant_id),
    do: %System{part: part, tenant_id: tenant_id}

  def system(part, nil) when is_atom(part), do: %System{part: part}

  def system(part, opts) when is_atom(part) and is_list(opts),
    do: %System{part: part, tenant_id: Keyword.get(opts, :tenant_id)}

  @doc """
  Build a stand-in admin actor for tests.

  Mirrors `SootCore.Actors.admin/1`: ash_pki resources are global
  (no tenant_id column), so the admin policy uses `authorize_if
  always()` and `tenant_id` is informational only.
  """
  @spec admin() :: %{role: :admin}
  def admin, do: %{role: :admin}

  @spec admin(binary()) :: %{role: :admin, tenant_id: binary()}
  def admin(tenant_id) when is_binary(tenant_id),
    do: %{role: :admin, tenant_id: tenant_id}
end
