defmodule AshPki.PoliciesTest do
  @moduledoc """
  Boundary tests for the default `policies` blocks shipped with
  `AshPki.CertificateAuthority`, `AshPki.Certificate`, and
  `AshPki.RevocationList`.

  Each test exercises the System-actor allow list and confirms a
  non-allowed actor is forbidden.
  """

  use ExUnit.Case, async: false

  alias AshPki.Actors

  setup do
    AshPki.Test.Factories.reset_ets!()
    root = AshPki.Test.Factories.fresh_root!("policy-root")
    intermediate = AshPki.Test.Factories.fresh_intermediate!(root.id, "policy-int")
    {:ok, root: root, intermediate: intermediate}
  end

  describe "AshPki.CertificateAuthority" do
    test ":issuer can read", %{intermediate: int} do
      assert {:ok, ^int} =
               Ash.get(AshPki.CertificateAuthority, int.id, actor: Actors.system(:issuer))
    end

    test ":trust_loader can read all active CAs" do
      require Ash.Query

      assert {:ok, [_ | _]} =
               AshPki.CertificateAuthority
               |> Ash.Query.filter(status == :active)
               |> Ash.read(actor: Actors.system(:trust_loader))
    end

    test ":trust_loader reads CAs without their key descriptor", %{root: root} do
      assert {:ok, [_ | _] = rows} =
               Ash.read(AshPki.CertificateAuthority, actor: Actors.system(:trust_loader))

      for row <- rows do
        assert %Ash.ForbiddenField{} = row.key_descriptor
        assert is_binary(row.certificate_pem)
      end

      assert {:ok, loaded} =
               Ash.load(root, [:key_descriptor],
                 actor: Actors.system(:trust_loader),
                 reuse_values?: false
               )

      assert %Ash.ForbiddenField{} = loaded.key_descriptor
    end

    test ":issuer and :crl_publisher read the key descriptor", %{root: root} do
      for part <- [:issuer, :crl_publisher] do
        assert {:ok, ca} =
                 Ash.get(AshPki.CertificateAuthority, root.id, actor: Actors.system(part))

        assert %{"private_key_pem" => "-----BEGIN" <> _} = ca.key_descriptor
      end
    end

    test ":crl_publisher can read", %{intermediate: int} do
      assert {:ok, ^int} =
               Ash.get(AshPki.CertificateAuthority, int.id, actor: Actors.system(:crl_publisher))
    end

    test "no actor is forbidden", %{intermediate: int} do
      assert {:error, %Ash.Error.Forbidden{}} = Ash.get(AshPki.CertificateAuthority, int.id)
    end

    test "non-System actor is forbidden", %{intermediate: int} do
      assert {:error, %Ash.Error.Forbidden{}} =
               Ash.get(AshPki.CertificateAuthority, int.id, actor: %{type: :user})
    end

    test "System actor with an unknown :part is forbidden", %{intermediate: int} do
      assert {:error, %Ash.Error.Forbidden{}} =
               Ash.get(AshPki.CertificateAuthority, int.id,
                 actor: %AshPki.Actors.System{part: :stranger}
               )
    end

    test "admin can read, but not the key descriptor", %{intermediate: int} do
      assert {:ok, read} = Ash.get(AshPki.CertificateAuthority, int.id, actor: Actors.admin())

      assert read.id == int.id
      assert read.certificate_pem == int.certificate_pem
      assert %Ash.ForbiddenField{field: :key_descriptor} = read.key_descriptor
    end
  end

  describe "the CA private key (key_descriptor)" do
    test "is a private, sensitive attribute" do
      attribute = Ash.Resource.Info.attribute(AshPki.CertificateAuthority, :key_descriptor)

      assert attribute.sensitive?
      refute attribute.public?

      refute :key_descriptor in Enum.map(
               Ash.Resource.Info.public_attributes(AshPki.CertificateAuthority),
               & &1.name
             )

      for action <- Ash.Resource.Info.actions(AshPki.CertificateAuthority),
          action.type in [:create, :update] do
        refute :key_descriptor in action.accept
      end
    end

    test "does not appear when a CA record is inspected or logged", %{root: root} do
      assert %{"private_key_pem" => "-----BEGIN" <> _ = pem} = root.key_descriptor

      inspected = inspect(root, limit: :infinity, printable_limit: :infinity)
      refute inspected =~ "PRIVATE KEY"
      refute inspected =~ pem
    end

    test "is not handed to an admin by any read, select or load", %{root: root} do
      require Ash.Query
      admin = Actors.admin()

      for query <- [
            AshPki.CertificateAuthority,
            Ash.Query.select(AshPki.CertificateAuthority, [:key_descriptor]),
            Ash.Query.for_read(AshPki.CertificateAuthority, :get_by_name, %{name: root.name})
          ] do
        assert {:ok, [_ | _] = rows} = Ash.read(query, actor: admin)

        for row <- rows do
          assert %Ash.ForbiddenField{} = row.key_descriptor
          refute inspect(row, limit: :infinity, printable_limit: :infinity) =~ "PRIVATE KEY"
        end
      end

      assert {:ok, loaded} = Ash.load(root, [:key_descriptor], actor: admin, reuse_values?: false)
      assert %Ash.ForbiddenField{} = loaded.key_descriptor
    end

    test "is not in what an admin gets back from creating or changing a CA", %{root: root} do
      admin = Actors.admin()

      assert {:ok, created} =
               AshPki.CertificateAuthority.create_root("admin-root", "/CN=admin-root", %{},
                 actor: admin
               )

      assert %Ash.ForbiddenField{} = created.key_descriptor

      assert {:ok, intermediate} =
               AshPki.CertificateAuthority.create_intermediate(
                 "admin-int",
                 root.id,
                 "/CN=admin-int",
                 %{},
                 actor: admin
               )

      assert %Ash.ForbiddenField{} = intermediate.key_descriptor

      assert {:ok, revoked} = AshPki.CertificateAuthority.revoke(intermediate, actor: admin)
      assert %Ash.ForbiddenField{} = revoked.key_descriptor
    end

    test "is refused to actors the resource policy refuses anyway", %{root: root} do
      for actor <- [nil, %{type: :user}, %AshPki.Actors.System{part: :mtls_resolver}] do
        assert {:error, %Ash.Error.Forbidden{}} =
                 Ash.get(AshPki.CertificateAuthority, root.id, actor: actor)
      end
    end

    test "is readable by the subsystems that sign", %{root: root} do
      for part <- [:issuer, :crl_publisher] do
        assert {:ok, read} =
                 Ash.get(AshPki.CertificateAuthority, root.id, actor: Actors.system(part))

        assert read.key_descriptor == root.key_descriptor
      end
    end
  end

  describe "AshPki.Certificate" do
    setup ctx do
      {_, leaf} =
        AshPki.Test.Factories.issue_cert!(ctx.intermediate.id, "/CN=policy-leaf")

      Map.put(ctx, :leaf, leaf)
    end

    test ":issuer can read", %{leaf: leaf} do
      assert {:ok, ^leaf} = Ash.get(AshPki.Certificate, leaf.id, actor: Actors.system(:issuer))
    end

    test ":mtls_resolver can read", %{leaf: leaf} do
      assert {:ok, ^leaf} =
               Ash.get(AshPki.Certificate, leaf.id, actor: Actors.system(:mtls_resolver))
    end

    test ":crl_publisher can read", %{leaf: leaf} do
      assert {:ok, ^leaf} =
               Ash.get(AshPki.Certificate, leaf.id, actor: Actors.system(:crl_publisher))
    end

    test ":trust_loader is forbidden (not in cert allow list)", %{leaf: leaf} do
      assert {:error, %Ash.Error.Forbidden{}} =
               Ash.get(AshPki.Certificate, leaf.id, actor: Actors.system(:trust_loader))
    end

    test "no actor is forbidden", %{leaf: leaf} do
      assert {:error, %Ash.Error.Forbidden{}} = Ash.get(AshPki.Certificate, leaf.id)
    end

    test "admin can read", %{leaf: leaf} do
      assert {:ok, ^leaf} =
               Ash.get(AshPki.Certificate, leaf.id, actor: Actors.admin())
    end

    test "admin can revoke, with a reason", %{leaf: leaf} do
      assert {:ok, revoked} =
               AshPki.Certificate.revoke(leaf, %{reason: :key_compromise}, actor: Actors.admin())

      assert revoked.status == :revoked
      assert revoked.revocation_reason == :key_compromise
      assert %DateTime{} = revoked.revoked_at
    end

    test "nobody else outside the allow list can revoke", %{leaf: leaf} do
      for actor <- [nil, %{role: :viewer}, Actors.system(:trust_loader)] do
        assert {:error, %Ash.Error.Forbidden{}} =
                 AshPki.Certificate.revoke(leaf, %{reason: :key_compromise}, actor: actor)
      end

      assert %{status: :active} = Ash.get!(AshPki.Certificate, leaf.id, authorize?: false)
    end
  end

  describe "AshPki.RevocationList" do
    setup ctx do
      {:ok, crl} = AshPki.RevocationList.publish(ctx.intermediate.id, authorize?: false)
      Map.put(ctx, :crl, crl)
    end

    test ":crl_publisher can read", %{crl: crl} do
      assert {:ok, ^crl} =
               Ash.get(AshPki.RevocationList, crl.id, actor: Actors.system(:crl_publisher))
    end

    test ":trust_loader can read", %{crl: crl} do
      assert {:ok, ^crl} =
               Ash.get(AshPki.RevocationList, crl.id, actor: Actors.system(:trust_loader))
    end

    test ":issuer is forbidden (not in CRL allow list)", %{crl: crl} do
      assert {:error, %Ash.Error.Forbidden{}} =
               Ash.get(AshPki.RevocationList, crl.id, actor: Actors.system(:issuer))
    end

    test "no actor is forbidden", %{crl: crl} do
      assert {:error, %Ash.Error.Forbidden{}} = Ash.get(AshPki.RevocationList, crl.id)
    end

    test "admin can read", %{crl: crl} do
      assert {:ok, ^crl} =
               Ash.get(AshPki.RevocationList, crl.id, actor: Actors.admin())
    end
  end
end
