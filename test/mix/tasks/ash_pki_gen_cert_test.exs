defmodule Mix.Tasks.AshPki.Gen.CertTest do
  use AshPki.DataCase, async: false

  setup do
    out =
      Path.join(
        System.tmp_dir!(),
        "ash_pki_gen_#{:erlang.unique_integer([:positive])}"
      )

    on_exit(fn -> File.rm_rf!(out) end)

    Mix.shell(Mix.Shell.Quiet)
    Mix.Tasks.AshPki.Init.run(["--out", out])

    {:ok, out: out}
  end

  test "issues a cert against the named intermediate", %{out: out} do
    args = [
      "--issuer",
      "intermediate",
      "--subject",
      "/CN=gen-cert-test",
      "--name",
      "gen-cert-test",
      "--out",
      out
    ]

    Mix.Tasks.AshPki.Gen.Cert.run(args)

    assert File.exists?(Path.join(out, "gen-cert-test.cert.pem"))
    assert File.exists?(Path.join(out, "gen-cert-test.csr.pem"))
    assert File.exists?(Path.join(out, "gen-cert-test.key.pem"))

    {:ok, cert} =
      X509.Certificate.from_pem(File.read!(Path.join(out, "gen-cert-test.cert.pem")))

    assert AshPki.PKI.subject_string(cert) =~ "CN=gen-cert-test"
  end

  test "every PEM file the tasks write ends with exactly one newline, so files concatenate",
       %{out: out} do
    Mix.Tasks.AshPki.Gen.Cert.run(
      ~w(--issuer intermediate --subject /CN=newline-test --name newline-test --out) ++ [out]
    )

    pems = Path.wildcard(Path.join(out, "*.pem"))

    for name <- ~w(newline-test.cert.pem newline-test.csr.pem newline-test.key.pem
                   root_ca.pem intermediate_ca.pem server_cert.pem server_chain.pem
                   server_key.pem trust_bundle.pem) do
      assert Path.join(out, name) in pems
    end

    for path <- pems do
      contents = File.read!(path)
      assert String.ends_with?(contents, "-----\n"), "#{path} does not end with a newline"
      refute String.ends_with?(contents, "\n\n"), "#{path} ends with more than one newline"
    end

    # What `cat newline-test.cert.pem intermediate_ca.pem` produces.
    glued =
      File.read!(Path.join(out, "newline-test.cert.pem")) <>
        File.read!(Path.join(out, "intermediate_ca.pem"))

    refute glued =~ "----------"
    assert {:ok, [_leaf, _intermediate]} = AshPki.PKI.parse_chain(glued)
  end

  test "parses dns/uri/ip SAN flags", %{out: out} do
    args = [
      "--issuer",
      "intermediate",
      "--subject",
      "/CN=san-test",
      "--name",
      "san-test",
      "--out",
      out,
      "--san",
      "dns:san-test.local",
      "--san",
      "ip:10.0.0.1"
    ]

    Mix.Tasks.AshPki.Gen.Cert.run(args)

    {:ok, cert} =
      X509.Certificate.from_pem(File.read!(Path.join(out, "san-test.cert.pem")))

    sans = AshPki.PKI.subject_alt_names(cert)
    assert Enum.any?(sans, &match?({:dNSName, ~c"san-test.local"}, &1))
    assert Enum.any?(sans, &match?({:iPAddress, _}, &1))
  end
end
