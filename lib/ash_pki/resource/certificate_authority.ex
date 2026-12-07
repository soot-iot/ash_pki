defmodule AshPki.Resource.CertificateAuthority do
  @moduledoc """
  `Ash.Resource` extension that injects the AshPki `CertificateAuthority`
  schema (root + intermediate CAs, key descriptor, the actions below, the
  standard code interface, and the `:issued_certificates` /
  `:revocation_lists` has_many relationships) into a consumer-owned
  resource module.

  ## Actions

    * `create_root` / `create_intermediate` - generate a key (`:software`
      strategy) and a self-signed root, or an intermediate signed by
      `parent_id`. A subordinate's path length constraint is one below
      its parent's, and a parent that has none left is refused.
    * `register` - create the CA row for a key that already exists
      elsewhere: a PKCS#11 token key (`:pkcs11`), a CA known only by its
      certificate (`:imported`), or an existing software key. Arguments:
      `key_descriptor`, and either `certificate_pem` (an existing CA
      certificate for that key) or `subject_dn` (self-sign a root, or
      with `parent_id` have that CA sign an intermediate). The
      certificate must be a CA certificate for the descriptor's key, and
      a signing strategy must prove it can sign with it.
    * `rotate` - retire the CA; `revoke` - revoke it. Either way it stops
      issuing and every certificate below it stops validating in
      `AshPki.Plug.MTLS`. A revoked intermediate appears on its parent's
      next CRL.

  Only `role: :root` CAs with `status: :active` are trust anchors; see
  `AshPki.TrustStore`.

  Usage and override semantics mirror `AshPki.Resource.Certificate`.
  The `:issued_certificates` and `:revocation_lists` has_many
  relationships are wired from the `pki do ... end` block:

      pki do
        certificate MyApp.Certificate
        revocation_list MyApp.RevocationList
      end

  Each option defaults to the shipped `AshPki.*` module when omitted.
  """

  @pki %Spark.Dsl.Section{
    name: :pki,
    describe: """
    Sibling-resource references for this CertificateAuthority resource.
    Used at compile time to wire the `:issued_certificates` and
    `:revocation_lists` has_many relationships.
    """,
    schema: [
      certificate: [
        type: :atom,
        default: AshPki.Certificate,
        doc: "The `Certificate` resource module these CAs issue against."
      ],
      revocation_list: [
        type: :atom,
        default: AshPki.RevocationList,
        doc: "The `RevocationList` resource module these CAs publish CRLs through."
      ]
    ]
  }

  use Spark.Dsl.Extension,
    sections: [@pki],
    transformers: [AshPki.Resource.CertificateAuthority.Transformers.Inject]
end
