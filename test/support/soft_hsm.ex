defmodule AshPki.Test.SoftHSM do
  @moduledoc """
  A throwaway SoftHSM2 token for the PKCS#11 tests.

  `available?/0` reports whether `softhsm2-util`, `pkcs11-tool`, the
  SoftHSM module and OpenSSL's pkcs11 engine are all present and
  `SOFTHSM2_CONF` was set when the BEAM started. The tests tagged
  `:softhsm` are excluded when it is false, unless
  `ASH_PKI_REQUIRE_SOFTHSM` is set (CI), in which case they fail.

  `SOFTHSM2_CONF` has to come from the outside: SoftHSM is a C library
  loaded into the BEAM and reads the variable with `getenv(3)`, which
  does not see `System.put_env/2`. The file it names is created here if
  it does not exist:

      SOFTHSM2_CONF=/tmp/ash_pki_softhsm/softhsm2.conf mix test
  """

  @module_candidates [
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib64/pkcs11/libsofthsm2.so",
    "/usr/local/lib/softhsm/libsofthsm2.so",
    "/opt/homebrew/lib/softhsm/libsofthsm2.so"
  ]

  @pin "648219"
  @pin_env "ASH_PKI_TEST_HSM_PIN"

  def module_path, do: Enum.find(@module_candidates, &File.exists?/1)
  def pin_env, do: @pin_env

  defp conf_path do
    case System.get_env("SOFTHSM2_CONF") do
      empty when empty in [nil, ""] -> nil
      path -> path
    end
  end

  def available? do
    conf_path() != nil and module_path() != nil and System.find_executable("softhsm2-util") != nil and
      System.find_executable("pkcs11-tool") != nil and engine_loadable?()
  end

  defp engine_loadable?, do: AshPki.KeyStrategy.PKCS11.default_engine_path() != nil

  @doc """
  Write the SoftHSM configuration named by `SOFTHSM2_CONF` (unless it
  exists) and initialise a fresh token. Returns `%{dir: scratch_dir,
  token: label}`.
  """
  def setup! do
    conf = conf_path()
    dir = Path.dirname(conf)

    if !File.exists?(conf) do
      File.mkdir_p!(Path.join(dir, "tokens"))

      File.write!(conf, """
      directories.tokendir = #{dir}/tokens
      objectstore.backend = file
      log.level = ERROR
      """)
    end

    System.put_env(@pin_env, @pin)
    token = "ash-pki-test-#{System.os_time(:millisecond)}"

    run!(
      "softhsm2-util",
      ~w(--init-token --free --label #{token} --pin #{@pin} --so-pin 99887766)
    )

    scratch = Path.join(System.tmp_dir!(), token)
    File.mkdir_p!(scratch)
    %{dir: scratch, token: token}
  end

  @doc """
  Generate a key pair in the token (`type` is a `pkcs11-tool` key type
  such as `"EC:prime256v1"` or `"rsa:2048"`) and return the descriptor an
  operator would write for it.
  """
  def generate_key!(%{dir: dir, token: token}, label, type) do
    id = Base.encode16(:crypto.strong_rand_bytes(4))
    base = ["--module", module_path(), "--token-label", token]

    run!(
      "pkcs11-tool",
      base ++
        ~w(--login --pin #{@pin} --keypairgen --key-type #{type} --label #{label} --id #{id})
    )

    der_path = Path.join(dir, "#{label}.pub.der")
    run!("pkcs11-tool", base ++ ~w(--read-object --type pubkey --label #{label} -o #{der_path}))

    public_key_pem =
      der_path |> File.read!() |> X509.PublicKey.from_der!() |> X509.PublicKey.to_pem()

    %{
      "type" => "pkcs11",
      "module_path" => module_path(),
      "key_id" => "pkcs11:token=#{token};object=#{label};type=private",
      "algorithm" => if(String.starts_with?(type, "rsa"), do: "rsa", else: "ecdsa"),
      "public_key_pem" => public_key_pem,
      "pin_env" => @pin_env
    }
  end

  defp run!(command, args) do
    case System.cmd(command, args, stderr_to_stdout: true) do
      {_, 0} -> :ok
      {output, status} -> raise "#{command} exited with #{status}: #{output}"
    end
  end
end
