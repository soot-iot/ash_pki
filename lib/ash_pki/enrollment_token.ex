defmodule AshPki.EnrollmentToken do
  @moduledoc """
  Default `EnrollmentToken` resource shipped with `ash_pki`.

  The schema is provided by the `AshPki.Resource.EnrollmentToken`
  extension. Tokens are stored hashed; the plaintext is returned exactly
  once on the result of `mint/3` via Ash resource metadata:

      enroller = AshPki.Actors.system(:enroller)
      {:ok, token} = AshPki.EnrollmentToken.mint(:device, "serial-001", at, actor: enroller)
      plaintext = Ash.Resource.get_metadata(token, :plaintext_token)
      # => "..."  (URL-safe base64, 32 random bytes)

  Redeeming looks the token up by its plaintext and claims it:

      with {:ok, token} <- AshPki.EnrollmentToken.find_by_plaintext(plaintext, actor: enroller),
           {:ok, _used} <- AshPki.EnrollmentToken.consume(token, actor: enroller) do
        # issue the certificate
      end

  `consume/2` succeeds at most once per token and never for an expired
  one: "unused and not expired" is a condition of the update itself, so
  two concurrent claims cannot both win. The loser gets an
  `Ash.Error.Invalid` wrapping `Ash.Error.Changes.StaleRecord`.

  Operators who need custom fields, scope_ref typing, or a different data
  layer should write their own resource module that applies the extension
  and register it via `config :ash_pki, enrollment_token:
  MyApp.EnrollmentToken`.
  """

  use Ash.Resource,
    otp_app: :ash_pki,
    domain: AshPki.Domain,
    data_layer: Ash.DataLayer.Ets,
    authorizers: [Ash.Policy.Authorizer],
    extensions: [AshPki.Resource.EnrollmentToken]

  ets do
    private? false
  end

  # Default policies (soot docs/POLICY-SPEC.md §4.1). `:enroller` is the subsystem
  # that mints tokens and redeems them during device enrollment.
  policies do
    bypass actor_attribute_equals(:role, :admin) do
      authorize_if always()
    end

    policy always() do
      access_type :strict
      authorize_if actor_attribute_equals(:part, :enroller)
    end
  end
end
