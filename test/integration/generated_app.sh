#!/usr/bin/env bash
# End-to-end check of `mix ash_pki.install` and the `mix ash_pki.*` tasks
# against a freshly generated application on Postgres.
#
#   DATABASE_URL=ecto://postgres:postgres@127.0.0.1:5432/ash_pki_generated_app \
#     test/integration/generated_app.sh
#
# Creates a throwaway Mix project in a temp directory that depends on this
# checkout, runs the installer, generates and runs the migrations, runs the
# tasks, and then runs test/integration/generated_app_check.exs inside the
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
      {:ash_postgres, "~> 2.6"},
      {:igniter, "~> 0.9"},
      {:simple_sat, "~> 0.1"}
    ]
  end
end
MIX

mkdir -p config
cat > config/config.exs <<'CONFIG'
import Config
config :ash, default_string_length_count: :codepoints
CONFIG

mix deps.get >/dev/null

step "mix ash_pki.install"
mix ash_pki.install --yes

# Point the generated Repo at the database under test.
cat >> config/dev.exs <<'CONFIG'

config :pki_host, PkiHost.Repo, url: System.fetch_env!("DATABASE_URL")
config :logger, level: :warning
CONFIG

step "mix ash.codegen (must produce the four tables)"
mix ash.codegen install_ash_pki
for table in certificate_authorities certificates revocation_lists enrollment_tokens; do
  grep -rq "create table(:$table" priv/repo/migrations ||
    { echo "no migration creates table $table"; exit 1; }
done

step "mix ash.setup"
mix ash.setup

step "mix ash_pki.init"
mix ash_pki.init --out priv/pki
test ! -e priv/pki/ash_pki.json || { echo "ash_pki.json written for a durable data layer"; exit 1; }

step "mix ash_pki.init a second time must fail (CA names are unique), not duplicate"
if mix ash_pki.init --out priv/pki >/dev/null 2>&1; then
  echo "second ash_pki.init succeeded"; exit 1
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

step "generated app OK"
