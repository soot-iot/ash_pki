# Run inside the generated application by generated_app.sh.
#
# Plays the silicon vendor: makes a signer CA and six device certificates
# outside the application, registers only the CA certificate (`:imported`),
# and leaves the device certificates on disk for `mix ash_pki.import_certs`.
[dir] = System.argv()
File.mkdir_p!(dir)

ca_key = X509.PrivateKey.new_ec(:secp256r1)
ca_cert = X509.Certificate.self_signed(ca_key, "/CN=Vendor Signer", template: :root_ca)

{:ok, _} =
  AshPki.certificate_authority().register(
    "vendor",
    %{key_strategy: :imported, certificate_pem: X509.Certificate.to_pem(ca_cert)},
    actor: AshPki.Actors.admin()
  )

device = fn name ->
  key = X509.PrivateKey.new_ec(:secp256r1)

  X509.PublicKey.derive(key)
  |> X509.Certificate.new("/CN=#{name}", ca_cert, ca_key, template: :server)
  |> X509.Certificate.to_pem()
end

File.write!(Path.join(dir, "device-a.pem"), device.("device-a"))
File.write!(Path.join(dir, "bundle.pem"), device.("device-b") <> device.("device-c"))

rows =
  for name <- ["device-d", "device-e", "device-f"] do
    [name, device.(name), "optiga_trust_m", ""]
  end

csv =
  NimbleCSV.RFC4180.dump_to_iodata([
    ["serial", "certificate_pem", "vendor", "vendor_meta"] | rows
  ])

File.write!(Path.join(dir, "manifest.csv"), csv)
