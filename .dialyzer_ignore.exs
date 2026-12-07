# Upstream `x509` library declares specs that reference types Erlang/OTP
# either renamed or stopped exporting (`:public_key.ec_public_key/0`) and a
# private record helper (`X509.ASN1.record/1`). Nothing we can fix from this
# repo; ignored so our own warnings stay visible.
#
# The pkcs11 strategy signs with a `%{algorithm:, engine:, sign_fun:}` map
# where `X509.{Certificate,CRL,CSR}` specs declare `X509.PrivateKey.t()`.
# `:public_key` accepts such custom keys at runtime (and x509 has clauses
# for them), but the specs are too narrow, so dialyzer flags the calls and
# then concludes the functions around them never return.
[
  {"lib/x509/certificate.ex", :unknown_type},
  {"lib/x509/crl.ex", :unknown_type},
  {"lib/x509/crl/entry.ex", :unknown_type},
  {"lib/x509/csr.ex", :unknown_type},
  {"lib/x509/public_key.ex", :unknown_type},
  {"lib/ash_pki/key_strategy/pkcs11.ex", :call},
  {"lib/ash_pki/key_strategy/pkcs11.ex", :no_return}
]
