defmodule AshPki.KeyStrategy.SoftwareTest do
  use ExUnit.Case, async: true

  alias AshPki.KeyStrategy.Software

  describe "sign_csr/4" do
    setup do
      {:ok, ca} = Software.generate()
      {:ok, ca_cert} = Software.self_sign(ca, "/CN=ca", [])
      csr = X509.CSR.new(X509.PrivateKey.new_ec(:secp256r1), "/O=claimed/CN=claimed")
      {:ok, ca: ca, ca_cert: ca_cert, csr: csr}
    end

    test "takes the subject from the CSR by default", ctx do
      {:ok, cert} = Software.sign_csr(ctx.ca, ctx.csr, ctx.ca_cert, [])
      assert AshPki.PKI.subject_string(cert) == "/O=claimed/CN=claimed"

      {:ok, cert} = Software.sign_csr(ctx.ca, ctx.csr, ctx.ca_cert, subject: nil)
      assert AshPki.PKI.subject_string(cert) == "/O=claimed/CN=claimed"
    end

    test ":subject replaces the CSR's subject", ctx do
      {:ok, cert} = Software.sign_csr(ctx.ca, ctx.csr, ctx.ca_cert, subject: "/O=t/CN=d")
      assert AshPki.PKI.subject_string(cert) == "/O=t/CN=d"
      assert X509.Certificate.public_key(cert) == X509.CSR.public_key(ctx.csr)

      rdn = X509.RDNSequence.new("/O=t2/CN=d2")
      {:ok, cert} = Software.sign_csr(ctx.ca, ctx.csr, ctx.ca_cert, subject: rdn)
      assert AshPki.PKI.subject_string(cert) == "/O=t2/CN=d2"
    end
  end

  describe "sign/3" do
    test "produces a signature that verifies against the descriptor's public key" do
      assert {:ok, descriptor} = Software.generate(type: :ec)
      body = "the contents of a contract bundle manifest"

      assert {:ok, signature} = Software.sign(descriptor, body)
      assert is_binary(signature)
      assert byte_size(signature) > 0

      {:ok, public} = Software.public_key(descriptor)
      assert :public_key.verify(body, :sha256, signature, public)
    end

    test "honours :digest_alg" do
      assert {:ok, descriptor} = Software.generate(type: :ec)
      body = "stuff"

      assert {:ok, sig_default} = Software.sign(descriptor, body)
      assert {:ok, sig_sha512} = Software.sign(descriptor, body, digest_alg: :sha512)

      {:ok, public} = Software.public_key(descriptor)
      assert :public_key.verify(body, :sha256, sig_default, public)
      assert :public_key.verify(body, :sha512, sig_sha512, public)
    end

    test "missing private key surfaces a clean error" do
      descriptor = %{"type" => "software"}
      assert {:error, :missing_private_key} = Software.sign(descriptor, "x")
    end
  end
end
