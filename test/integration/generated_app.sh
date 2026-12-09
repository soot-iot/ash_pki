#!/usr/bin/env bash
# End-to-end check of `mix ash_pki.install` and the `mix ash_pki.*` tasks
# against a freshly generated application on Postgres.
#
#   DATABASE_URL=ecto://postgres:postgres@127.0.0.1:5432/ash_pki_generated_app \
#     test/integration/generated_app.sh
#
# Creates a throwaway Mix project in a temp directory whose only
# dependencies are this checkout and igniter (no ash_postgres, no SAT
# solver, no config: the installer has to bring all of that), runs the
# installer, runs the migrations it generated, runs the tasks, and then runs test/integration/generated_app_check.exs inside the
# app (data-layer level concurrency checks). The database named in
# DATABASE_URL is created by the script and dropped again at the end.
set -euo pipefail

: "${DATABASE_URL:?set DATABASE_URL to a database this script may create and drop}"

repo="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
app="$work/pki_host"
export MIX_ENV=dev

cleanup() {
  status=$?
  if [ -d "$app/_build" ]; then (cd "$app" && mix ecto.drop --quiet >/dev/null 2>&1 || true); fi
  rm -rf "$work"
  exit $status
}
trap cleanup EXIT

step() { printf '\n==> %s\n' "$*"; }

step "Generating host application in $app"
(cd "$work" && mix new pki_host --sup >/dev/null)
cd "$app"

cat > mix.exs <<MIX
defmodule PkiHost.MixProject do
  use Mix.Project

  def project do
    [app: :pki_host, version: "0.1.0", elixir: "~> 1.18", deps: deps()]
  end

  def application do
    [extra_applications: [:logger], mod: {PkiHost.Application, []}]
  end

  defp deps do
    [
      {:ash_pki, path: "$repo"},
      {:igniter, "~> 0.9"}
    ]
  end
end
MIX

mix deps.get >/dev/null

step "mix ash_pki.install"
mix ash_pki.install --yes

for expected in ':ash_postgres' ':simple_sat'; do
  grep -q "{$expected," mix.exs || { echo "installer did not add $expected"; exit 1; }
done
grep -q "default_string_length_count: :codepoints" config/config.exs ||
  { echo "installer did not set default_string_length_count"; exit 1; }
test -f priv/pki/.gitkeep || { echo "priv/pki/.gitkeep missing"; exit 1; }

# Point the generated Repo at the database under test.
cat >> config/dev.exs <<'CONFIG'

config :pki_host, PkiHost.Repo, url: System.fetch_env!("DATABASE_URL")
config :logger, level: :warning
CONFIG

step "The installer's codegen must have produced the four tables"
ls priv/repo/migrations/*_install_ash_pki.exs >/dev/null ||
  { echo "no migration named install_ash_pki"; exit 1; }
for table in certificate_authorities certificates revocation_lists enrollment_tokens; do
  grep -rq "create table(:$table" priv/repo/migrations ||
    { echo "no migration creates table $table"; exit 1; }
done

step "mix ash.setup"
mix ash.setup

# Every installer that composes ash_postgres.install has it queue
# `ash.codegen initialize` again. Two migrations of that name do not run.
step "A second ash_postgres-composing install must not add an 'initialize' migration"
before="$(ls priv/repo/migrations | wc -l)"
mix ash_pki.install --yes
mix ash_postgres.install --yes
if ls priv/repo/migrations | grep -q '_initialize'; then
  echo "a migration named initialize was generated"; exit 1
fi
mix ash.codegen second_installer
mix ash.setup
test "$(ls priv/repo/migrations | wc -l)" = "$before" ||
  { echo "re-running the installer generated migrations"; ls priv/repo/migrations; exit 1; }

step "mix ash_pki.init"
mix ash_pki.init --out priv/pki
test ! -e priv/pki/ash_pki.json || { echo "ash_pki.json written for a durable data layer"; exit 1; }

step "The written bundles hold two certificates each"
for bundle in server_chain.pem trust_bundle.pem; do
  count="$(openssl crl2pkcs7 -nocrl -certfile "priv/pki/$bundle" |
    openssl pkcs7 -print_certs -noout | grep -c '^subject')"
  test "$count" = 2 || { echo "$bundle holds $count certificate(s), expected 2"; exit 1; }
  if grep -q -e '-----END CERTIFICATE----------BEGIN' "priv/pki/$bundle"; then
    echo "$bundle joins two PEM blocks on one line"; exit 1
  fi
done
openssl verify -CAfile priv/pki/trust_bundle.pem priv/pki/server_cert.pem

step "mix ash_pki.init a second time reuses the CAs and keeps the server key"
before=$(cat priv/pki/root_ca.pem priv/pki/intermediate_ca.pem priv/pki/server_key.pem | sha256sum)
mix ash_pki.init --out priv/pki >/dev/null
after=$(cat priv/pki/root_ca.pem priv/pki/intermediate_ca.pem priv/pki/server_key.pem | sha256sum)
if [ "$before" != "$after" ]; then
  echo "second ash_pki.init replaced the hierarchy or the server key"; exit 1
fi

step "mix ash_pki.gen.cert (separate BEAM: the CAs must come from Postgres)"
mix ash_pki.gen.cert --issuer intermediate --subject "/CN=device-001/O=Example" \
  --name device-001 --san dns:device-001.local
openssl verify -CAfile priv/pki/root_ca.pem -untrusted priv/pki/intermediate_ca.pem \
  priv/pki/device-001.cert.pem

step "Preparing a vendor CA and device certificates"
mix run "$repo/test/integration/generated_app_prepare.exs" "$work/vendor"

step "mix ash_pki.import_certs --cert / --bundle / --csv"
mix ash_pki.import_certs --issuer vendor --cert "$work/vendor/device-a.pem" --vendor atecc608
mix ash_pki.import_certs --issuer vendor --bundle "$work/vendor/bundle.pem" --vendor atecc608
mix ash_pki.import_certs --issuer vendor --csv "$work/vendor/manifest.csv"

step "Checks inside the application"
mix run "$repo/test/integration/generated_app_check.exs" "$work/vendor"

# Last, because it rewrites the schema: a resource that is gone (file,
# snapshot and table) is generated again by the installer, and the
# migration for it must not reuse the name of the first one, or Ecto
# refuses to migrate at all.
step "Re-installing after a generated resource was deleted: a second, differently named migration"
mix run --no-start -e '
  {:ok, _} = Application.ensure_all_started(:ecto_sql)
  {:ok, _} = Application.ensure_all_started(:postgrex)
  {:ok, _} = PkiHost.Repo.start_link()
  PkiHost.Repo.query!("DROP TABLE enrollment_tokens")
' || { echo "could not drop enrollment_tokens"; exit 1; }
rm lib/pki_host/enrollment_token.ex
rm -rf priv/resource_snapshots/repo/enrollment_tokens
mix ash_pki.install --yes
test -f lib/pki_host/enrollment_token.ex || { echo "installer did not generate EnrollmentToken again"; exit 1; }
ls priv/repo/migrations/*_install_ash_pki_2.exs >/dev/null ||
  { echo "no migration named install_ash_pki_2: $(ls priv/repo/migrations)"; exit 1; }
test "$(ls priv/repo/migrations/*_install_ash_pki.exs | wc -l)" = 1 ||
  { echo "two migrations named install_ash_pki"; exit 1; }
mix ash.migrate
mix ash.codegen --check

step "generated app OK"
