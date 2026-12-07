defmodule Mix.Tasks.AshPki.ImportCerts do
  @shortdoc "Bulk-import pre-provisioned device certificates"

  @moduledoc """
  Bulk-import pre-provisioned device certificates from a vendor
  manifest. Three input shapes are supported:

      # CSV with header `serial,certificate_pem,vendor[,vendor_meta]`
      mix ash_pki.import_certs --issuer intermediate --csv vendor_manifest.csv

      # Concatenated PEM bundle
      mix ash_pki.import_certs --issuer intermediate --bundle device_certs.pem \\
                              [--vendor atecc608]

      # A single cert PEM
      mix ash_pki.import_certs --issuer intermediate --cert device_001.pem \\
                              [--vendor optiga_trust_m]

  Reports the number of inserted rows and any rows that were skipped
  with their (line / cert index) and reason.

  The issuer is looked up in `AshPki.certificate_authority/0` and rows are
  created in `AshPki.certificate/0`, i.e. the resources registered under
  `config :ash_pki`. Run it against a durable data layer: with the
  ETS-backed library defaults the CAs are reloaded from
  `<pki-dir>/ash_pki.json` (default `priv/pki`, as written by
  `mix ash_pki.init`) so the manifest can be validated, but the imported
  rows are gone when the task exits.
  """

  use Mix.Task

  alias AshPki.Certificate.Bulk

  @switches [
    issuer: :string,
    csv: :string,
    bundle: :string,
    cert: :string,
    vendor: :string,
    default_vendor: :string,
    pki_dir: :string
  ]

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")
    {opts, _} = OptionParser.parse!(args, strict: @switches)

    issuer = fetch_issuer!(Keyword.fetch!(opts, :issuer), opts)

    sources =
      [
        Keyword.get(opts, :csv) && {:csv, Keyword.fetch!(opts, :csv)},
        Keyword.get(opts, :bundle) && {:bundle, Keyword.fetch!(opts, :bundle)},
        Keyword.get(opts, :cert) && {:cert, Keyword.fetch!(opts, :cert)}
      ]
      |> Enum.reject(&is_nil/1)

    case sources do
      [] -> Mix.raise("provide one of --csv, --bundle, or --cert")
      [{kind, path}] -> do_import(issuer, kind, path, opts)
      _ -> Mix.raise("--csv, --bundle, and --cert are mutually exclusive; pick one")
    end
  end

  defp fetch_issuer!(issuer_name, opts) do
    ca_module = AshPki.certificate_authority()

    if AshPki.Persistence.ephemeral?(ca_module) do
      _ =
        AshPki.Persistence.load!(Keyword.get(opts, :pki_dir, "priv/pki"),
          certificate_authority: ca_module
        )
    end

    case ca_module.get_by_name(issuer_name, actor: issuer_actor()) do
      {:ok, issuer} -> issuer
      {:error, _} -> Mix.raise("no certificate authority named #{inspect(issuer_name)}")
    end
  end

  defp do_import(issuer, :csv, path, opts) do
    csv = File.read!(path)

    {:ok, %{inserted: n, errors: errors}} =
      Bulk.import_csv(issuer.id, csv,
        certificate: AshPki.certificate(),
        default_vendor: Keyword.get(opts, :default_vendor, "custom")
      )

    report(n, errors)
  end

  defp do_import(issuer, :bundle, path, opts) do
    bundle = File.read!(path)

    {:ok, %{inserted: n, errors: errors}} =
      Bulk.import_pem_bundle(issuer.id, bundle,
        certificate: AshPki.certificate(),
        vendor: Keyword.get(opts, :vendor, "custom")
      )

    report(n, errors)
  end

  defp do_import(issuer, :cert, path, opts) do
    pem = File.read!(path)
    metadata = %{"vendor" => Keyword.get(opts, :vendor, "custom")}

    case AshPki.certificate().import_certificate(issuer.id, pem, %{metadata: metadata},
           actor: issuer_actor()
         ) do
      {:ok, cert} ->
        Mix.shell().info("==> imported cert (serial #{cert.serial}, fp #{cert.fingerprint})")

      {:error, reason} ->
        Mix.raise("import failed: #{inspect(reason)}")
    end
  end

  defp issuer_actor, do: AshPki.Actors.system(:issuer)

  defp report(inserted, errors) do
    Mix.shell().info("==> imported #{inserted} cert(s)")

    case errors do
      [] ->
        :ok

      _ ->
        Mix.shell().info("    skipped #{length(errors)} row(s):")

        Enum.each(errors, fn {line, reason} ->
          Mix.shell().info("      line #{line}: #{inspect(reason)}")
        end)
    end
  end
end
