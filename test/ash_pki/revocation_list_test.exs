defmodule AshPki.RevocationListTest do
  use AshPki.DataCase, async: false

  setup do
    root = Factories.fresh_root!()
    intermediate = Factories.fresh_intermediate!(root.id)
    {:ok, root: root, intermediate: intermediate}
  end

  test "publish/1 produces a CRL containing every revoked cert for the CA", ctx do
    {_p1, leaf1} = Factories.issue_cert!(ctx.intermediate.id, "/CN=d1")
    {_p2, leaf2} = Factories.issue_cert!(ctx.intermediate.id, "/CN=d2")
    {_p3, _leaf3} = Factories.issue_cert!(ctx.intermediate.id, "/CN=d3")

    {:ok, _} = AshPki.Certificate.revoke(leaf1, %{reason: :superseded}, authorize?: false)
    {:ok, _} = AshPki.Certificate.revoke(leaf2, %{reason: :key_compromise}, authorize?: false)

    {:ok, crl_row} = AshPki.RevocationList.publish(ctx.intermediate.id, authorize?: false)

    assert crl_row.sequence == 1
    assert crl_row.status == :current

    [{:CertificateList, _, _, _} = crl_record | _] =
      :public_key.pem_decode(crl_row.crl_pem)
      |> Enum.map(fn entry -> :public_key.pem_entry_decode(entry) end)
      |> List.wrap()

    {:ok, intermediate_cert} = X509.Certificate.from_pem(ctx.intermediate.certificate_pem)
    assert :public_key.pkix_crl_verify(crl_record, intermediate_cert)
  end

  test "publish/1 supersedes the previous current CRL", ctx do
    {_p, leaf} = Factories.issue_cert!(ctx.intermediate.id, "/CN=d1")
    {:ok, _} = AshPki.Certificate.revoke(leaf, %{reason: :superseded}, authorize?: false)

    {:ok, first} = AshPki.RevocationList.publish(ctx.intermediate.id, authorize?: false)
    {:ok, second} = AshPki.RevocationList.publish(ctx.intermediate.id, authorize?: false)

    {:ok, all} = AshPki.RevocationList.for_ca(ctx.intermediate.id, authorize?: false)
    statuses = Map.new(all, &{&1.id, &1.status})

    assert statuses[first.id] == :superseded
    assert statuses[second.id] == :current
    assert second.sequence == first.sequence + 1
  end

  test "a revoked subordinate CA is listed on its parent's CRL", ctx do
    {:ok, _} = AshPki.CertificateAuthority.revoke(ctx.intermediate, authorize?: false)
    {:ok, row} = AshPki.RevocationList.publish(ctx.root.id, authorize?: false)

    serials =
      row.crl_pem |> X509.CRL.from_pem!() |> X509.CRL.list() |> Enum.map(&X509.CRL.Entry.serial/1)

    assert serials == [String.to_integer(ctx.intermediate.serial)]
  end

  test "concurrent publishes for one CA get distinct, gapless sequence numbers", ctx do
    results =
      1..25
      |> Task.async_stream(
        fn _ -> AshPki.RevocationList.publish(ctx.intermediate.id, authorize?: false) end,
        max_concurrency: 25,
        timeout: 30_000
      )
      |> Enum.map(fn {:ok, result} -> result end)

    assert Enum.all?(results, &match?({:ok, _}, &1))

    {:ok, all} = AshPki.RevocationList.for_ca(ctx.intermediate.id, authorize?: false)
    assert all |> Enum.map(& &1.sequence) |> Enum.sort() == Enum.to_list(1..25)

    assert [current] = Enum.filter(all, &(&1.status == :current))
    assert current.sequence == 25
  end

  test "publishing for an unknown CA fails" do
    assert {:error, _} = AshPki.RevocationList.publish(Ash.UUID.generate(), authorize?: false)
  end
end

defmodule AshPki.CRLDistributionTest do
  use AshPki.DataCase, async: false
  import Plug.Test

  alias AshPki.Plug.CRL

  setup do
    root = Factories.fresh_root!("crl-root")
    on_exit(fn -> Application.delete_env(:ash_pki, :crl_base_url) end)
    {:ok, root: root}
  end

  defp get(path), do: :get |> conn(path) |> CRL.call(CRL.init([]))

  defp distribution_points(pem) do
    case X509.Certificate.extension(X509.Certificate.from_pem!(pem), :crl_distribution_points) do
      nil ->
        []

      {:Extension, _, _, points} ->
        for {:DistributionPoint, {:fullName, names}, _, _} <- points,
            {:uniformResourceIdentifier, uri} <- names,
            do: to_string(uri)
    end
  end

  describe "AshPki.Plug.CRL" do
    test "serves the current CRL as DER and PEM", ctx do
      {_key, leaf} = Factories.issue_cert!(ctx.root.id, "/CN=gone")
      {:ok, _} = AshPki.Certificate.revoke(leaf, %{reason: :key_compromise}, authorize?: false)
      {:ok, _old} = AshPki.RevocationList.publish(ctx.root.id, authorize?: false)
      {:ok, row} = AshPki.RevocationList.publish(ctx.root.id, authorize?: false)

      conn = get("/#{ctx.root.id}.crl")
      assert conn.status == 200
      assert conn.halted
      assert Plug.Conn.get_resp_header(conn, "content-type") == ["application/pkix-crl"]
      assert [cache] = Plug.Conn.get_resp_header(conn, "cache-control")
      assert cache =~ "max-age=3600"

      crl = X509.CRL.from_der!(conn.resp_body)
      assert X509.CRL.valid?(crl, X509.Certificate.from_pem!(ctx.root.certificate_pem))
      assert [entry] = X509.CRL.list(crl)
      assert Integer.to_string(X509.CRL.Entry.serial(entry)) == leaf.serial

      pem = get("/#{ctx.root.id}.pem")
      assert pem.status == 200
      assert pem.resp_body == row.crl_pem
    end

    test "404 before anything is published, for unknown CAs and for other paths", ctx do
      assert get("/#{ctx.root.id}.crl").status == 404
      assert get("/#{Ash.UUID.generate()}.crl").status == 404
      assert get("/not-a-uuid.crl").status == 404
      assert get("/#{ctx.root.id}.txt").status == 404
      assert get("/#{ctx.root.id}").status == 404
      assert get("/a/#{ctx.root.id}.crl").status == 404
    end

    test "only GET and HEAD", ctx do
      conn = :post |> conn("/#{ctx.root.id}.crl") |> CRL.call(CRL.init([]))
      assert conn.status == 405
    end

    test "serves a consumer-owned RevocationList given as an option" do
      alias AshPki.Test.Custom

      {:ok, ca} = Custom.CertificateAuthority.create_root("custom-crl-root", "/CN=custom")
      {:ok, _} = Custom.RevocationList.publish(ca.id)

      conn =
        :get
        |> conn("/#{ca.id}.crl")
        |> CRL.call(CRL.init(revocation_list: Custom.RevocationList))

      assert conn.status == 200
      assert get("/#{ca.id}.crl").status == 404
    after
      for resource <- [AshPki.Test.Custom.CertificateAuthority, AshPki.Test.Custom.RevocationList] do
        :ets.delete_all_objects(resource)
      end
    end
  end

  describe "CRL distribution point" do
    test "certificates carry none when no base URL is configured", ctx do
      {_key, leaf} = Factories.issue_cert!(ctx.root.id, "/CN=plain")
      assert distribution_points(leaf.certificate_pem) == []
      assert AshPki.crl_distribution_point(ctx.root.id) == nil
    end

    test "issued leaf and subordinate CA certificates point at the issuer's CRL", ctx do
      Application.put_env(:ash_pki, :crl_base_url, "https://pki.example.test/crl/")
      url = "https://pki.example.test/crl/#{ctx.root.id}.crl"

      {_key, leaf} = Factories.issue_cert!(ctx.root.id, "/CN=pointed")
      intermediate = Factories.fresh_intermediate!(ctx.root.id, "crl-int")

      assert distribution_points(leaf.certificate_pem) == [url]
      assert distribution_points(intermediate.certificate_pem) == [url]

      {_key, lower} = Factories.issue_cert!(intermediate.id, "/CN=lower")

      assert distribution_points(lower.certificate_pem) ==
               ["https://pki.example.test/crl/#{intermediate.id}.crl"]

      # The certificate still validates and authenticates.
      assert {:ok, _} =
               AshPki.Plug.MTLS.authenticate(
                 X509.Certificate.from_pem!(lower.certificate_pem),
                 []
               )
    end

    test "the URL is the path the plug serves", ctx do
      Application.put_env(:ash_pki, :crl_base_url, "https://pki.example.test/crl")
      {:ok, _} = AshPki.RevocationList.publish(ctx.root.id, authorize?: false)

      "https://pki.example.test/crl" <> path = AshPki.crl_distribution_point(ctx.root.id)
      assert get(path).status == 200
    end
  end
end
