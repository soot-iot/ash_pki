defmodule AshPki.KeyStrategy.PKCS11 do
  @moduledoc """
  CA signing keys held in a PKCS#11 token (SoftHSM2, YubiHSM, CloudHSM,
  a smart card, ...). The private key never leaves the token; this
  strategy only asks the token for signatures.

  ## How it reaches the token

  Signing goes through OpenSSL's `pkcs11` engine
  ([libp11](https://github.com/OpenSC/libp11), Debian/Ubuntu package
  `libengine-pkcs11-openssl`), loaded with `:crypto.engine_load/3`, and is
  handed to `:public_key` as a custom signing function. Requirements on
  the host:

    * Erlang/OTP built against OpenSSL 3.x with engine support
      (`:crypto.info_lib/0`; `:crypto.engine_list/0` must not raise).
      The engine API is deprecated in OpenSSL 3 and absent from
      OpenSSL 4; on such a build every signing call returns
      `{:error, {:engine_load_failed, _}}`.
    * the `pkcs11` engine (`pkcs11.so`) and the token's PKCS#11 module.

  One engine instance talks to one PKCS#11 module and logs in with one
  PIN, so all `:pkcs11` CAs in a BEAM node must use the same
  `module_path` and should live in the same token.

  Tested in this repository against SoftHSM2 (see
  `test/ash_pki/key_strategy/pkcs11_softhsm_test.exs`).

  ## Descriptor shape

      %{
        "type"           => "pkcs11",
        "module_path"    => "/usr/lib/softhsm/libsofthsm2.so",
        "engine_path"    => nil | "/usr/lib/x86_64-linux-gnu/engines-3/pkcs11.so",
        "key_id"         => "pkcs11:token=ca;object=root-key;type=private",
        "algorithm"      => "ecdsa" | "rsa",
        "public_key_pem" => "-----BEGIN PUBLIC KEY-----...",
        "pin_env"        => "ASH_PKI_HSM_PIN"
      }

  - `module_path` - the PKCS#11 module (`.so`) of the token.
  - `engine_path` - optional path of the engine's `pkcs11.so`; without it
    `default_engine_path/0` is used.
  - `key_id` - a PKCS#11 URI selecting the private key
    (`pkcs11-tool --list-objects`).
  - `algorithm` - the key type.
  - `public_key_pem` - the public half, read out at provisioning time
    (`pkcs11-tool --read-object --type pubkey ... | openssl pkey -pubin
    -inform DER`).
  - `pin_env` - name of the OS environment variable holding the user PIN.
    The PIN itself is never stored.

  ## Provisioning

  Keys are generated in the token with the vendor's tooling (e.g.
  `pkcs11-tool --keypairgen`), so `generate/1` returns
  `{:error, {:external_provisioning_required, hint}}` and the
  `create_root` / `create_intermediate` actions do not apply. Create the
  CA row with the `register` action of the `CertificateAuthority`
  resource, passing the descriptor:

      MyApp.CertificateAuthority.register("hsm-root",
        %{key_strategy: :pkcs11, key_descriptor: descriptor, subject_dn: "/CN=HSM Root"})
  """

  @behaviour AshPki.KeyStrategy

  @impl true
  def name, do: :pkcs11

  @impl true
  def can_sign?, do: true

  @impl true
  def generate(_opts) do
    {:error,
     {:external_provisioning_required,
      "Generate the keypair in the token with `pkcs11-tool --keypairgen` (or vendor tooling), " <>
        "build a descriptor with module_path, key_id, algorithm, public_key_pem and pin_env, " <>
        "and create the CA with the `register` action."}}
  end

  @impl true
  def public_key(%{"public_key_pem" => pem}) when is_binary(pem) do
    case X509.PublicKey.from_pem(pem) do
      {:ok, key} -> {:ok, key}
      {:error, reason} -> {:error, {:invalid_public_key, reason}}
    end
  end

  def public_key(_), do: {:error, :missing_public_key}

  @impl true
  def csr(descriptor, subject, opts \\ []) do
    with {:ok, public} <- public_key(descriptor),
         {:ok, key} <- engine_key(descriptor) do
      guarded(fn -> X509.CSR.new(key, subject, Keyword.put(opts, :public_key, public)) end)
    end
  end

  @impl true
  def sign_csr(descriptor, csr, issuer_cert, opts \\ []) do
    with {:ok, key} <- engine_key(descriptor),
         true <- X509.CSR.valid?(csr) || {:error, :invalid_csr_signature} do
      subject = Keyword.get(opts, :subject) || X509.CSR.subject(csr)

      guarded(fn ->
        X509.Certificate.new(X509.CSR.public_key(csr), subject, issuer_cert, key,
          template: Keyword.get(opts, :template, :server),
          validity: Keyword.get(opts, :validity_days, 90),
          extensions: Keyword.get(opts, :extensions, []),
          hash: Keyword.get(opts, :hash, :sha256),
          serial: Keyword.get(opts, :serial, {:random, 20})
        )
      end)
    end
  end

  @impl true
  def self_sign(descriptor, subject, opts \\ []) do
    with {:ok, public} <- public_key(descriptor),
         {:ok, key} <- engine_key(descriptor) do
      guarded(fn ->
        # X509 cannot derive the public key from a key that lives in a
        # token, and `X509.Certificate.new/5` wants an issuer certificate
        # to copy the issuer name from. A throwaway certificate carrying
        # only the subject name stands in; the real public key and the
        # token's signature make the result self-signed.
        placeholder =
          X509.Certificate.self_signed(X509.PrivateKey.new_ec(:secp256r1), subject,
            template: :root_ca
          )

        X509.Certificate.new(public, subject, placeholder, key,
          template: Keyword.get(opts, :template, :root_ca),
          validity: Keyword.get(opts, :validity_days, 365 * 10),
          hash: Keyword.get(opts, :hash, :sha256),
          serial: Keyword.get(opts, :serial, {:random, 20}),
          extensions:
            Keyword.merge([authority_key_identifier: false], Keyword.get(opts, :extensions, []))
        )
      end)
    end
  end

  @impl true
  def sign_crl(descriptor, issuer_cert, entries, opts \\ []) do
    with {:ok, key} <- engine_key(descriptor) do
      guarded(fn ->
        X509.CRL.new(
          entries,
          issuer_cert,
          key,
          Keyword.merge([hash: :sha256, next_update_in_days: 7], opts)
        )
      end)
    end
  end

  @impl true
  def sign(descriptor, body, opts \\ []) when is_binary(body) do
    digest_alg = Keyword.get(opts, :digest_alg, :sha256)

    with {:ok, key} <- engine_key(descriptor) do
      guarded(fn -> :public_key.sign(body, digest_alg, key) end)
    end
  end

  @doc """
  Build the signing key `:public_key` and `X509` accept in place of a
  private key: a map with the algorithm, the loaded engine, the key id
  and a `sign_fun` that asks the token for the signature.

  Validates the descriptor first, so a misconfiguration is reported as
  `{:missing, field}` / `{:pin_env_unset, var}` rather than as an opaque
  OpenSSL error.
  """
  @spec engine_key(map()) :: {:ok, map()} | {:error, term()}
  def engine_key(descriptor) do
    with {:ok, algorithm} <- fetch_algorithm(descriptor),
         {:ok, key_id} <- fetch_key_id(descriptor),
         {:ok, module_path} <- fetch_module_path(descriptor),
         {:ok, pin} <- fetch_pin(descriptor),
         {:ok, engine} <- load_engine(Map.get(descriptor, "engine_path"), module_path),
         :ok <- ensure_pin(engine, pin) do
      ref = %{engine: engine, key_id: key_id}

      sign_fun = fn message, digest_type, options ->
        :crypto.sign(algorithm, digest_type, message, ref, options)
      end

      # `sign_fun` is what `:public_key` uses; `X509.CSR` calls
      # `:crypto.sign/4` with the map itself and needs `key_id`.
      {:ok, %{algorithm: algorithm, engine: engine, key_id: key_id, sign_fun: sign_fun}}
    end
  end

  @doc """
  Whether the PKCS#11 engine and the descriptor's module can be loaded on
  this host.
  """
  @spec available?(map()) :: boolean()
  def available?(descriptor) do
    with {:ok, module_path} <- fetch_module_path(descriptor),
         {:ok, _} <- load_engine(Map.get(descriptor, "engine_path"), module_path) do
      true
    else
      _ -> false
    end
  end

  # libp11 ignores the `password` of an engine key map; the PIN is set on
  # the engine instead. Setting it again makes libp11 log out and back in,
  # which invalidates key handles, so it is only done when it changes.
  defp ensure_pin(engine, pin) do
    cache_key = {__MODULE__, :pin}
    digest = :crypto.hash(:sha256, pin)

    if :persistent_term.get(cache_key, nil) == digest do
      :ok
    else
      case :crypto.engine_ctrl_cmd_string(engine, "PIN", pin) do
        :ok -> :persistent_term.put(cache_key, digest)
        {:error, reason} -> {:error, {:pin_rejected, reason}}
      end
    end
  end

  defp guarded(fun) do
    {:ok, fun.()}
  rescue
    error -> {:error, {:pkcs11_signing_failed, Exception.message(error)}}
  end

  defp fetch_algorithm(%{"algorithm" => "ecdsa"}), do: {:ok, :ecdsa}
  defp fetch_algorithm(%{"algorithm" => "rsa"}), do: {:ok, :rsa}

  defp fetch_algorithm(%{"algorithm" => other}),
    do: {:error, {:unknown_algorithm, other}}

  defp fetch_algorithm(_), do: {:error, {:missing, :algorithm}}

  defp fetch_key_id(%{"key_id" => key_id}) when is_binary(key_id), do: {:ok, key_id}
  defp fetch_key_id(_), do: {:error, {:missing, :key_id}}

  defp fetch_pin(%{"pin_env" => env_var}) when is_binary(env_var) do
    case System.get_env(env_var) do
      nil -> {:error, {:pin_env_unset, env_var}}
      "" -> {:error, {:pin_env_unset, env_var}}
      pin -> {:ok, pin}
    end
  end

  defp fetch_pin(_), do: {:error, {:missing, :pin_env}}

  defp fetch_module_path(%{"module_path" => path}) when is_binary(path) and path != "",
    do: {:ok, path}

  defp fetch_module_path(_), do: {:error, {:missing, :module_path}}

  # The engine is loaded once per node and reused: every
  # `:crypto.engine_load/3` call would otherwise create another instance.
  defp load_engine(engine_path, module_path) do
    cache_key = {__MODULE__, :engine}

    case :persistent_term.get(cache_key, nil) do
      {^module_path, engine} ->
        {:ok, engine}

      {other, _engine} ->
        {:error, {:pkcs11_module_conflict, loaded: other, requested: module_path}}

      nil ->
        load_and_cache_engine(engine_path, module_path, cache_key)
    end
  end

  defp load_and_cache_engine(engine_path, module_path, cache_key) do
    cond do
      not File.exists?(module_path) ->
        {:error, {:module_not_found, module_path}}

      engine_path && not File.exists?(engine_path) ->
        {:error, {:engine_not_found, engine_path}}

      true ->
        with {:ok, engine} <- do_load_engine(engine_path, module_path) do
          :persistent_term.put(cache_key, {module_path, engine})
          {:ok, engine}
        end
    end
  end

  @engine_dirs [
    "/usr/lib/x86_64-linux-gnu/engines-3",
    "/usr/lib/aarch64-linux-gnu/engines-3",
    "/usr/lib64/engines-3",
    "/usr/lib/engines-3",
    "/usr/local/lib/engines-3",
    "/opt/homebrew/lib/engines-3"
  ]

  @doc """
  Where the `pkcs11` engine is expected when the descriptor has no
  `engine_path`: `$OPENSSL_ENGINES/pkcs11.so`, then the usual
  `engines-3` directories. `nil` when none of them has it.
  """
  @spec default_engine_path() :: String.t() | nil
  def default_engine_path do
    [System.get_env("OPENSSL_ENGINES") | @engine_dirs]
    |> Enum.reject(&(&1 in [nil, ""]))
    |> Enum.map(&Path.join(&1, "pkcs11.so"))
    |> Enum.find(&File.exists?/1)
  end

  defp do_load_engine(engine_path, module_path) do
    engine_path = engine_path || default_engine_path()
    # Without a path OpenSSL resolves the engine id in its own engines
    # directory, which only works when the Erlang runtime was built
    # against the system OpenSSL.
    so_path = if engine_path, do: [{"SO_PATH", engine_path}], else: []
    pre_cmds = so_path ++ [{"ID", "pkcs11"}, {"LIST_ADD", "1"}, {"LOAD", ""}]

    case :crypto.engine_load("dynamic", pre_cmds, [{"MODULE_PATH", module_path}]) do
      {:ok, engine} -> {:ok, engine}
      {:error, reason} -> {:error, {:engine_load_failed, reason}}
    end
  rescue
    error -> {:error, {:engine_load_failed, Exception.message(error)}}
  end
end
