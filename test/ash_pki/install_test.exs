defmodule Mix.Tasks.AshPki.InstallTest do
  use ExUnit.Case, async: false

  import Igniter.Test

  # Igniter evaluates the consumer project's `config/config.exs` into
  # the live `Application` env so installer steps can inspect it. That
  # means our "register the four modules" step leaks
  # `Test.Certificate`, `Test.EnrollmentToken`, etc. into the ash_pki
  # app env for the rest of this test run, which can break any
  # subsequent test that resolves `AshPki.<resource>()` via config.
  # Snapshot the relevant keys before each test and restore on exit.
  setup do
    keys = [
      :certificate,
      :certificate_authority,
      :revocation_list,
      :enrollment_token
    ]

    snapshot =
      for key <- keys,
          {:ok, value} <- [Application.fetch_env(:ash_pki, key)],
          do: {key, value}

    on_exit(fn ->
      for key <- keys do
        Application.delete_env(:ash_pki, key)
      end

      for {key, value} <- snapshot do
        Application.put_env(:ash_pki, key, value)
      end
    end)

    :ok
  end

  defp setup_project do
    test_project(files: %{})
  end

  describe "info/2" do
    test "exposes the documented option schema" do
      info = Mix.Tasks.AshPki.Install.info([], nil)
      assert info.group == :ash_pki
      assert info.schema == [yes: :boolean]
      assert info.aliases == [y: :yes]
    end

    test "tolerates --example, which the umbrella installer hands to every child" do
      igniter = setup_project() |> Igniter.compose_task("ash_pki.install", ["--example"])
      assert Enum.any?(igniter.notices, &(&1 =~ "ash_pki installed"))
    end
  end

  describe "domain registration" do
    test "generates the application's own PKI domain listing the four resources" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "lib/test/pki.ex")

      assert content =~ "defmodule Test.Pki"
      assert content =~ "use Ash.Domain"

      for module <- ~w(CertificateAuthority Certificate RevocationList EnrollmentToken) do
        assert content =~ "resource(Test.#{module})"
      end
    end

    test "registers that domain, not the library's, in :ash_domains" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      diff = diff(result, only: "config/config.exs")
      assert diff =~ "ash_domains: [Test.Pki]"
      refute diff =~ "AshPki.Domain"
    end
  end

  describe "trust material directory" do
    test "creates priv/pki/.gitkeep placeholder" do
      setup_project()
      |> Igniter.compose_task("ash_pki.install", [])
      |> assert_creates("priv/pki/.gitkeep")
    end
  end

  describe "formatter" do
    test "imports the :ash_pki formatter rules" do
      setup_project()
      |> Igniter.compose_task("ash_pki.install", [])
      |> assert_has_patch(".formatter.exs", """
      + |  import_deps: [:ash_pki]
      """)
    end
  end

  describe "config" do
    test "does not write a global key strategy (it is a per-CA attribute)" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      refute diff(result, only: "config/config.exs") =~ "key_strategy"
    end
  end

  describe "what Ash needs to compile and authorize the generated resources" do
    test "sets default_string_length_count when the host has not" do
      content =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])
        |> generated_source("config/config.exs")

      assert content =~ "config :ash, default_string_length_count: :codepoints"
    end

    test "keeps a default_string_length_count the host already chose" do
      result =
        test_project(
          files: %{
            "config/config.exs" => """
            import Config
            config :ash, default_string_length_count: :graphemes
            """
          }
        )
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "config/config.exs")
      assert content =~ "default_string_length_count: :graphemes"
      refute content =~ ":codepoints"
    end

    test "adds :simple_sat when the host has no SAT solver" do
      setup_project()
      |> Igniter.compose_task("ash_pki.install", [])
      |> assert_has_patch("mix.exs", """
      + |      {:simple_sat, "~> 0.1"}
      """)
    end

    for solver <- [:picosat_elixir, :simple_sat] do
      test "leaves the deps alone when the host already has #{solver}" do
        setup_project()
        |> Igniter.Project.Deps.add_dep({unquote(solver), ">= 0.0.0"})
        |> apply_igniter!()
        |> Igniter.compose_task("ash_pki.install", [])
        |> assert_unchanged("mix.exs")
      end
    end
  end

  describe "the CA key descriptor" do
    test "the generated CertificateAuthority restricts it with a field policy" do
      content =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])
        |> generated_source("lib/test/certificate_authority.ex")

      assert content =~ "field_policies do"
      assert content =~ "private_fields(:include)"
      assert content =~ "field_policy :key_descriptor do"
    end
  end

  describe "idempotency" do
    test "running twice is a no-op on .formatter.exs" do
      setup_project()
      |> Igniter.compose_task("ash_pki.install", [])
      |> apply_igniter!()
      |> Igniter.compose_task("ash_pki.install", [])
      |> assert_unchanged(".formatter.exs")
    end

    test "running twice is a no-op on config/config.exs" do
      setup_project()
      |> Igniter.compose_task("ash_pki.install", [])
      |> apply_igniter!()
      |> Igniter.compose_task("ash_pki.install", [])
      |> assert_unchanged("config/config.exs")
    end
  end

  describe "next-steps notice" do
    test "always emits an ash_pki installed notice" do
      igniter =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      assert Enum.any?(igniter.notices, &(&1 =~ "ash_pki installed"))
    end

    test "notice mentions ash_pki.init for first-time CA bootstrap" do
      igniter =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      assert Enum.any?(igniter.notices, &(&1 =~ "ash_pki.init"))
    end

    test "notice mentions the generated AshPostgres-backed resources" do
      igniter =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      assert Enum.any?(igniter.notices, &(&1 =~ "AshPostgres-backed"))
    end

    test "queues one codegen named after this installer when it generated resources" do
      igniter = setup_project() |> Igniter.compose_task("ash_pki.install", [])

      assert [{"ash.codegen", ["install_ash_pki"]}] =
               Enum.filter(igniter.tasks, &match?({"ash.codegen", _}, &1))
    end

    test "takes the `initialize` codegen of ash_postgres.install out again" do
      igniter =
        setup_project()
        |> Ash.Igniter.codegen("initialize")
        |> Ash.Igniter.codegen("initialize")
        |> Ash.Igniter.codegen("install_other")
        |> Igniter.compose_task("ash_pki.install", [])

      assert [{"ash.codegen", ["install_ash_pki"]}] =
               Enum.filter(igniter.tasks, &match?({"ash.codegen", _}, &1))
    end

    test "leaves another installer's codegen name alone when nothing is generated here" do
      igniter =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])
        |> apply_igniter!()
        |> Ash.Igniter.codegen("initialize")
        |> Ash.Igniter.codegen("install_other")
        |> Igniter.compose_task("ash_pki.install", [])

      assert [{"ash.codegen", ["install_other"]}] =
               Enum.filter(igniter.tasks, &match?({"ash.codegen", _}, &1))
    end

    test "the generated CertificateAuthority shows its key descriptor to the signing actors only" do
      igniter = setup_project() |> Igniter.compose_task("ash_pki.install", [])

      source = igniter.rewrite |> Rewrite.source!("lib/test/certificate_authority.ex")
      content = Rewrite.Source.get(source, :content)

      [_, field_policy] = String.split(content, "field_policy :key_descriptor do", parts: 2)
      [field_policy, _] = String.split(field_policy, "end", parts: 2)

      assert field_policy =~ ":issuer"
      assert field_policy =~ ":crl_publisher"
      refute field_policy =~ ":trust_loader"
    end

    test "queues no codegen when the resources are already there" do
      igniter =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])
        |> apply_igniter!()
        |> Ash.Igniter.codegen("initialize")
        |> Igniter.compose_task("ash_pki.install", [])

      assert Enum.filter(igniter.tasks, &match?({"ash.codegen", _}, &1)) == []
    end

    test "generating resources when a migration already carries the name: a suffix" do
      migration = "defmodule Test.Repo.Migrations.InstallAshPki do\nend\n"

      queued = fn files ->
        result =
          test_project(files: Map.new(files, &{"priv/repo/migrations/#{&1}.exs", migration}))
          |> Igniter.compose_task("ash_pki.install", [])

        for {"ash.codegen", [name]} <- result.tasks, do: name
      end

      assert queued.(["20260101000000_install_ash_pki_extensions_1"]) == ["install_ash_pki"]

      assert queued.([
               "20260101000000_install_ash_pki_extensions_1",
               "20260101000001_install_ash_pki"
             ]) == ["install_ash_pki_2"]

      assert queued.([
               "20260101000001_install_ash_pki",
               "20260201000000_install_ash_pki_2"
             ]) == ["install_ash_pki_3"]
    end

    test "notice mentions ash.codegen + ash.setup" do
      igniter =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      assert Enum.any?(igniter.notices, &(&1 =~ "mix ash.codegen install_ash_pki"))
      assert Enum.any?(igniter.notices, &(&1 =~ "mix ash.setup"))
    end
  end

  describe "info/2 composes" do
    test "composes ash_postgres.install" do
      info = Mix.Tasks.AshPki.Install.info([], nil)
      assert "ash_postgres.install" in info.composes
    end
  end

  describe "AshPostgres consumer resources" do
    @resource_files [
      "lib/test/certificate_authority.ex",
      "lib/test/certificate.ex",
      "lib/test/revocation_list.ex",
      "lib/test/enrollment_token.ex"
    ]

    defp generated_source(igniter, path) do
      source = igniter.rewrite.sources[path]

      assert source,
             "expected #{inspect(path)} to have been generated, but it was not. " <>
               "Created files: #{inspect(Map.keys(igniter.rewrite.sources))}"

      Rewrite.Source.get(source, :content)
    end

    test "generates the four consumer resource modules under lib/<app>/" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      for path <- @resource_files do
        assert_creates(result, path)
      end
    end

    test "Certificate module wires AshPostgres + the AshPki.Resource.Certificate extension" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "lib/test/certificate.ex")

      assert content =~ "defmodule Test.Certificate"
      assert content =~ "use Ash.Resource"
      assert content =~ "otp_app: :test"
      assert content =~ "domain: Test.Pki"
      assert content =~ "data_layer: AshPostgres.DataLayer"
      assert content =~ "extensions: [AshPki.Resource.Certificate]"
      assert content =~ ~s|table("certificates")|
      assert content =~ "repo(Test.Repo)"
    end

    test "Certificate module includes a pki block referencing Test.CertificateAuthority" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "lib/test/certificate.ex")

      assert content =~ "pki do"
      assert content =~ "certificate_authority(Test.CertificateAuthority)"
    end

    test "CertificateAuthority module wires AshPostgres + the AshPki.Resource.CertificateAuthority extension" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "lib/test/certificate_authority.ex")

      assert content =~ "defmodule Test.CertificateAuthority"
      assert content =~ "extensions: [AshPki.Resource.CertificateAuthority]"
      assert content =~ "data_layer: AshPostgres.DataLayer"
      assert content =~ ~s|table("certificate_authorities")|
      assert content =~ "repo(Test.Repo)"
    end

    test "CertificateAuthority module relates to certificate and revocation_list" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "lib/test/certificate_authority.ex")

      assert content =~ "pki do"
      assert content =~ "certificate(Test.Certificate)"
      assert content =~ "revocation_list(Test.RevocationList)"
    end

    test "RevocationList module relates to certificate_authority and certificate" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "lib/test/revocation_list.ex")

      assert content =~ "defmodule Test.RevocationList"
      assert content =~ "extensions: [AshPki.Resource.RevocationList]"
      assert content =~ "pki do"
      assert content =~ "certificate_authority(Test.CertificateAuthority)"
      assert content =~ "certificate(Test.Certificate)"
      assert content =~ ~s|table("revocation_lists")|
    end

    test "all four resources carry authorizer + admin bypass" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      for path <- [
            "lib/test/certificate_authority.ex",
            "lib/test/certificate.ex",
            "lib/test/revocation_list.ex",
            "lib/test/enrollment_token.ex"
          ] do
        content = generated_source(result, path)

        assert content =~ "authorizers: [Ash.Policy.Authorizer]",
               "expected authorizer in #{path}"

        assert content =~ "policies do",
               "expected policies block in #{path}"

        assert content =~ "bypass actor_attribute_equals(:role, :admin) do",
               "expected admin bypass in #{path}"
      end
    end

    test "EnrollmentToken module is generated without a pki block" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      content = generated_source(result, "lib/test/enrollment_token.ex")

      assert content =~ "defmodule Test.EnrollmentToken"
      assert content =~ "extensions: [AshPki.Resource.EnrollmentToken]"
      assert content =~ "data_layer: AshPostgres.DataLayer"
      assert content =~ ~s|table("enrollment_tokens")|
      assert content =~ "repo(Test.Repo)"
      assert content =~ "actor_attribute_equals(:part, :enroller)"
      refute content =~ "pki do"
    end

    test "registers all four modules in config/config.exs under :ash_pki" do
      result =
        setup_project()
        |> Igniter.compose_task("ash_pki.install", [])

      diff = diff(result, only: "config/config.exs")

      assert diff =~ "certificate_authority: Test.CertificateAuthority"
      assert diff =~ "certificate: Test.Certificate"
      assert diff =~ "revocation_list: Test.RevocationList"
      assert diff =~ "enrollment_token: Test.EnrollmentToken"
    end

    test "running the installer twice does not churn lib/test/certificate.ex" do
      setup_project()
      |> Igniter.compose_task("ash_pki.install", [])
      |> apply_igniter!()
      |> Igniter.compose_task("ash_pki.install", [])
      |> assert_unchanged("lib/test/certificate.ex")
    end

    test "running the installer twice does not churn lib/test/certificate_authority.ex" do
      setup_project()
      |> Igniter.compose_task("ash_pki.install", [])
      |> apply_igniter!()
      |> Igniter.compose_task("ash_pki.install", [])
      |> assert_unchanged("lib/test/certificate_authority.ex")
    end
  end
end
