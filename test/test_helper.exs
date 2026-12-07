softhsm? = AshPki.Test.SoftHSM.available?()

if System.get_env("ASH_PKI_REQUIRE_SOFTHSM") not in [nil, ""] and not softhsm? do
  raise "ASH_PKI_REQUIRE_SOFTHSM is set but SOFTHSM2_CONF is unset, or softhsm2-util, " <>
          "pkcs11-tool, libsofthsm2.so or the OpenSSL pkcs11 engine is missing"
end

ExUnit.start(capture_log: true, exclude: if(softhsm?, do: [], else: [:softhsm]))
