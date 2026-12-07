# Run inside the generated application by generated_app.sh, after the mix
# tasks. Everything here goes through the application's own
# Postgres-backed resources.
[dir] = System.argv()

ca = AshPki.certificate_authority()
cert = AshPki.certificate()
crl = AshPki.revocation_list()
token = AshPki.enrollment_token()
admin = AshPki.Actors.admin()
enroller = AshPki.Actors.system(:enroller)

check = fn label, condition ->
  if condition do
    IO.puts("    ok: #{label}")
  else
    IO.puts("    FAILED: #{label}")
    System.halt(1)
  end
end

for module <- [ca, cert, crl, token] do
  check.(
    "#{inspect(module)} is Postgres-backed and owned by PkiHost.Pki",
    Ash.DataLayer.data_layer(module) == AshPostgres.DataLayer and
      Ash.Resource.Info.domain(module) == PkiHost.Pki
  )
end

# -- what the tasks left behind ------------------------------------------
{:ok, intermediate} = ca.get_by_name("intermediate", actor: admin)
{:ok, vendor} = ca.get_by_name("vendor", actor: admin)

{:ok, issued} = cert.active_for_issuer(intermediate.id, actor: admin)
check.("ash_pki.init + gen.cert left 2 certificates under the intermediate", length(issued) == 2)

{:ok, imported} = cert.active_for_issuer(vendor.id, actor: admin)
check.("import_certs stored 1 + 2 + 3 vendor certificates", length(imported) == 6)

check.(
  "imported rows carry their vendor",
  imported |> Enum.map(& &1.metadata["vendor"]) |> Enum.frequencies() ==
    %{"atecc608" => 3, "optiga_trust_m" => 3}
)

# -- the CA private key stays with the signing subsystems ----------------
check.(
  "an admin reading a CA does not get its key descriptor",
  match?(%Ash.ForbiddenField{}, intermediate.key_descriptor) and
    not (inspect(intermediate, limit: :infinity, printable_limit: :infinity) =~ "PRIVATE KEY")
)

{:ok, as_issuer} = ca.get_by_name("intermediate", actor: AshPki.Actors.system(:issuer))

check.(
  "the :issuer subsystem does, and inspect redacts it",
  match?(%{"private_key_pem" => "-----BEGIN" <> _}, as_issuer.key_descriptor) and
    not (inspect(as_issuer, limit: :infinity, printable_limit: :infinity) =~ "PRIVATE KEY")
)

{:ok, as_trust_loader} =
  ca.get_by_name("intermediate", actor: AshPki.Actors.system(:trust_loader))

check.(
  "the :trust_loader subsystem reads the CA but not its key descriptor",
  match?(%Ash.ForbiddenField{}, as_trust_loader.key_descriptor) and
    is_binary(as_trust_loader.certificate_pem)
)

# -- mTLS against Postgres ------------------------------------------------
device = "priv/pki/device-001.cert.pem" |> File.read!() |> X509.Certificate.from_pem!()
# No :certificate option: the plug has to find the application's
# resources through `config :ash_pki`.
plug_opts = []

check.(
  "issued device certificate authenticates",
  match?(
    {:ok, %{issuer_id: id}} when id == intermediate.id,
    AshPki.Plug.MTLS.authenticate(device, plug_opts)
  )
)

vendor_device = dir |> Path.join("device-a.pem") |> File.read!() |> X509.Certificate.from_pem!()

check.(
  "imported vendor device certificate authenticates",
  match?({:ok, _}, AshPki.Plug.MTLS.authenticate(vendor_device, plug_opts))
)

# -- enrollment token: one winner among concurrent claims ----------------
valid_until = DateTime.add(DateTime.utc_now(), 3600, :second)

winners =
  for round <- 1..10 do
    {:ok, minted} = token.mint(:device, "race-#{round}", valid_until, actor: enroller)

    1..12
    |> Task.async_stream(fn _ -> token.consume(minted, actor: enroller) end,
      max_concurrency: 12,
      timeout: 30_000
    )
    |> Enum.count(&match?({:ok, {:ok, _}}, &1))
  end

check.("exactly one of 12 concurrent consumes wins, 10 rounds", winners == List.duplicate(1, 10))

{:ok, expired} =
  token.mint(:device, "expired", DateTime.add(DateTime.utc_now(), -5, :second), actor: enroller)

check.(
  "an expired token cannot be consumed",
  match?({:error, _}, token.consume(expired, actor: enroller))
)

# -- CRL: concurrent publishes get distinct sequence numbers -------------
[first | _] = issued
{:ok, _} = cert.revoke(first, %{reason: :key_compromise}, actor: admin)

results =
  1..12
  |> Task.async_stream(fn _ -> crl.publish(intermediate.id, actor: admin) end,
    max_concurrency: 12,
    timeout: 60_000
  )
  |> Enum.map(fn {:ok, result} -> result end)

check.("12 concurrent CRL publishes all succeed", Enum.all?(results, &match?({:ok, _}, &1)))

{:ok, lists} = crl.for_ca(intermediate.id, actor: admin)

check.(
  "their sequence numbers are 1..12",
  lists |> Enum.map(& &1.sequence) |> Enum.sort() == Enum.to_list(1..12)
)

check.("exactly one CRL is current", Enum.count(lists, &(&1.status == :current)) == 1)

check.(
  "the revoked certificate no longer authenticates",
  AshPki.Plug.MTLS.authenticate(X509.Certificate.from_pem!(first.certificate_pem), plug_opts) ==
    {:error, :certificate_revoked}
)

# -- revoking the intermediate breaks the chain --------------------------
{:ok, _} = ca.revoke(intermediate, actor: admin)

check.(
  "after revoking the intermediate its certificates stop authenticating",
  match?(
    {:error, {:ca_not_active, "intermediate", :revoked}},
    AshPki.Plug.MTLS.authenticate(device, plug_opts)
  )
)
