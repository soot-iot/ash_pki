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

  test "the directory is kept out of git, and a .gitignore that is there is left alone",
       %{out: out} do
    Mix.shell(Mix.Shell.Quiet)
    Mix.Tasks.AshPki.Init.run(["--out", out])

    ignore = Path.join(out, ".gitignore")
    assert File.read!(ignore) =~ ~r/^\*$/m

    File.write!(ignore, "server_key.pem\n")
    Mix.Tasks.AshPki.Init.run(["--out", out])
    assert File.read!(ignore) == "server_key.pem\n"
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

  test "the bundles hold two certificates each, also when the stored PEMs lost their newline",
       %{out: out} do
    Mix.shell(Mix.Shell.Quiet)
    Mix.Tasks.AshPki.Init.run(["--out", out])

    for {file, subjects} <- [
          {"server_chain.pem", ["/CN=localhost", "/CN=AshPki Intermediate CA"]},
          {"trust_bundle.pem", ["/CN=AshPki Root CA", "/CN=AshPki Intermediate CA"]}
        ] do
      pem = File.read!(Path.join(out, file))

      refute pem =~ "----------"
      assert String.ends_with?(pem, "-----END CERTIFICATE-----\n")
      assert {:ok, certs} = AshPki.PKI.parse_chain(pem)
      assert Enum.map(certs, &AshPki.PKI.subject_string/1) == subjects
    end
  end

  test "a second run reuses the CAs and keeps the server key", %{out: out} do
    Mix.shell(Mix.Shell.Quiet)
    Mix.Tasks.AshPki.Init.run(["--out", out])
    root = File.read!(Path.join(out, "root_ca.pem"))
    key = File.read!(Path.join(out, "server_key.pem"))
    File.rm!(Path.join(out, "intermediate_ca.pem"))

    Mix.Tasks.AshPki.Init.run(["--out", out])

    assert {:ok, cas} = Ash.read(AshPki.certificate_authority(), authorize?: false)
    assert cas |> Enum.map(& &1.name) |> Enum.sort() == ["intermediate", "root"]
    assert File.read!(Path.join(out, "root_ca.pem")) == root
    assert File.read!(Path.join(out, "server_key.pem")) == key
    assert File.exists?(Path.join(out, "intermediate_ca.pem"))
  end

  test "a run that stopped after the root CA is finished by running again", %{out: out} do
    Mix.shell(Mix.Shell.Quiet)
    actor = AshPki.Actors.system(:issuer)

    {:ok, root} =
      AshPki.certificate_authority().create_root("root", "/CN=Earlier Root", %{}, actor: actor)

    Mix.Tasks.AshPki.Init.run(["--out", out])

    assert {:ok, cas} = Ash.read(AshPki.certificate_authority(), authorize?: false)
    assert cas |> Enum.map(& &1.name) |> Enum.sort() == ["intermediate", "root"]
    assert File.read!(Path.join(out, "root_ca.pem")) =~ String.trim(root.certificate_pem)

    assert {:ok, [_, _]} =
             out |> Path.join("trust_bundle.pem") |> File.read!() |> AshPki.PKI.parse_chain()
  end

  test "join_pems/1 ends every block with exactly one newline" do
    cert = fn cn ->
      X509.PrivateKey.new_ec(:secp256r1)
      |> X509.Certificate.self_signed(cn)
      |> X509.Certificate.to_pem()
    end

    a = cert.("/CN=a")
    b = cert.("/CN=b")

    for pems <- [[String.trim(a), String.trim(b)], [a <> "\n\n", "\n" <> b], [a, b]] do
      joined = AshPki.PKI.join_pems(pems)

      assert joined == String.trim(a) <> "\n" <> String.trim(b) <> "\n"
      assert {:ok, [_, _]} = AshPki.PKI.parse_chain(joined)
    end

    assert AshPki.PKI.join_pems([]) == ""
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
