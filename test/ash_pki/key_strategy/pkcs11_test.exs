defmodule AshPki.KeyStrategy.PKCS11Test do
  # Descriptor validation only; signing against a real token is covered
  # by pkcs11_softhsm_test.exs.
  use ExUnit.Case, async: true

  alias AshPki.KeyStrategy.PKCS11

  describe "name/0 and can_sign?/0" do
    test "the strategy advertises itself as :pkcs11" do
      assert PKCS11.name() == :pkcs11
    end

    test "can sign (in principle)" do
      assert PKCS11.can_sign?()
    end
  end

  describe "generate/1" do
    test "refuses; the operator provisions the HSM externally" do
      assert {:error, {:external_provisioning_required, msg}} = PKCS11.generate([])
      assert msg =~ "pkcs11-tool"
    end
  end

  describe "public_key/1" do
    test "returns the cached PEM when present" do
      private = X509.PrivateKey.new_ec(:secp256r1)
      pub_pem = X509.PublicKey.derive(private) |> X509.PublicKey.to_pem()

      assert {:ok, pub} = PKCS11.public_key(%{"public_key_pem" => pub_pem})
      assert match?({:ECPoint, _}, pub) or is_tuple(pub)
    end

    test "missing PEM is reported" do
      assert {:error, :missing_public_key} = PKCS11.public_key(%{})
    end

    test "garbage PEM is reported" do
      assert {:error, {:invalid_public_key, _}} =
               PKCS11.public_key(%{"public_key_pem" => "not a pem"})
    end
  end

  describe "engine_key/1 — descriptor validation" do
    @valid_descriptor %{
      "type" => "pkcs11",
      "module_path" => "/nonexistent/libsofthsm2.so",
      "key_id" => "pkcs11:object=ca;type=private",
      "algorithm" => "ecdsa",
      "public_key_pem" => "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n",
      "pin_env" => "ASH_PKI_PKCS11_PIN_TEST"
    }

    test "missing module_path is rejected" do
      desc = Map.delete(@valid_descriptor, "module_path")
      assert {:error, {:missing, :module_path}} = PKCS11.engine_key(desc)
    end

    test "missing key_id is rejected" do
      desc = Map.delete(@valid_descriptor, "key_id")
      assert {:error, {:missing, :key_id}} = PKCS11.engine_key(desc)
    end

    test "missing algorithm is rejected" do
      desc = Map.delete(@valid_descriptor, "algorithm")
      assert {:error, {:missing, :algorithm}} = PKCS11.engine_key(desc)
    end

    test "unknown algorithm is rejected" do
      desc = Map.put(@valid_descriptor, "algorithm", "schnorr")
      assert {:error, {:unknown_algorithm, "schnorr"}} = PKCS11.engine_key(desc)
    end

    test "missing pin_env is rejected" do
      desc = Map.delete(@valid_descriptor, "pin_env")
      assert {:error, {:missing, :pin_env}} = PKCS11.engine_key(desc)
    end

    test "unset pin_env env var is rejected" do
      System.delete_env(@valid_descriptor["pin_env"])
      assert {:error, {:pin_env_unset, _}} = PKCS11.engine_key(@valid_descriptor)
    end

    test "a module path that does not exist is reported" do
      System.put_env(@valid_descriptor["pin_env"], "1234")

      try do
        assert {:error, {:module_not_found, "/nonexistent/libsofthsm2.so"}} =
                 PKCS11.engine_key(@valid_descriptor)
      after
        System.delete_env(@valid_descriptor["pin_env"])
      end
    end
  end

  describe "available?/1" do
    test "returns false when the configured module doesn't exist" do
      refute PKCS11.available?(%{
               "module_path" => "/nonexistent/libsofthsm2.so",
               "key_id" => "x",
               "algorithm" => "ecdsa",
               "pin_env" => "X"
             })
    end
  end

  describe "sign/3 (without HSM)" do
    test "an empty descriptor surfaces a clean error rather than crashing" do
      assert {:error, {:missing, _}} = PKCS11.sign(%{}, "body")
    end
  end
end
