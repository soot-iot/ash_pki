defmodule Mix.Tasks.AshPki.InitTest do
  use AshPki.DataCase, async: false

  setup do
    out =
      Path.join(
        System.tmp_dir!(),
        "ash_pki_init_#{:erlang.unique_integer([:positive])}"
      )

    on_exit(fn -> File.rm_rf!(out) end)
    {:ok, out: out}
  end

  test "writes the expected trust material under --out", %{out: out} do
    Mix.shell(Mix.Shell.Quiet)
    Mix.Tasks.AshPki.Init.run(["--out", out, "--server-cn", "init-test.local"])

    assert File.exists?(Path.join(out, "root_ca.pem"))
    assert File.exists?(Path.join(out, "intermediate_ca.pem"))
    assert File.exists?(Path.join(out, "server_cert.pem"))
    assert File.exists?(Path.join(out, "server_chain.pem"))
    assert File.exists?(Path.join(out, "server_key.pem"))
    assert File.exists?(Path.join(out, "trust_bundle.pem"))
    assert File.exists?(Path.join(out, "ash_pki.json"))
  end

  test "the issued server cert chains through the intermediate to the root", %{out: out} do
    Mix.shell(Mix.Shell.Quiet)
    Mix.Tasks.AshPki.Init.run(["--out", out])

    {:ok, root} = X509.Certificate.from_pem(File.read!(Path.join(out, "root_ca.pem")))

    {:ok, inter} =
      X509.Certificate.from_pem(File.read!(Path.join(out, "intermediate_ca.pem")))

    {:ok, leaf} =
      X509.Certificate.from_pem(File.read!(Path.join(out, "server_cert.pem")))

    chain = [X509.Certificate.to_der(inter), X509.Certificate.to_der(leaf)]
    assert {:ok, _} = :public_key.pkix_path_validation(X509.Certificate.to_der(root), chain, [])
  end

  describe "with resources registered under config :ash_pki" do
    alias AshPki.Test.Custom

    setup do
      reset = fn ->
        for resource <- [Custom.CertificateAuthority, Custom.Certificate],
            :ets.whereis(resource) != :undefined,
            do: :ets.delete_all_objects(resource)
      end

      reset.()
      Application.put_env(:ash_pki, :certificate_authority, Custom.CertificateAuthority)
      Application.put_env(:ash_pki, :certificate, Custom.Certificate)

      on_exit(fn ->
        Application.delete_env(:ash_pki, :certificate_authority)
        Application.delete_env(:ash_pki, :certificate)
        reset.()
      end)
    end

    test "init and gen.cert create their rows in the registered resources", %{out: out} do
      Mix.shell(Mix.Shell.Quiet)
      Mix.Tasks.AshPki.Init.run(["--out", out])

      assert {:ok, []} = Ash.read(AshPki.CertificateAuthority, authorize?: false)
      assert {:ok, cas} = Ash.read(Custom.CertificateAuthority, authorize?: false)
      assert cas |> Enum.map(& &1.name) |> Enum.sort() == ["intermediate", "root"]

      Mix.Tasks.AshPki.Gen.Cert.run([
        "--issuer",
        "intermediate",
        "--subject",
        "/CN=custom-device",
        "--name",
        "custom-device",
        "--out",
        out
      ])

      assert {:ok, []} = Ash.read(AshPki.Certificate, authorize?: false)
      assert {:ok, certs} = Ash.read(Custom.Certificate, authorize?: false)
      assert Enum.any?(certs, &(&1.subject_dn =~ "CN=custom-device"))
    end
  end
end
