defmodule AshPki.EnrollmentTokenTest do
  use AshPki.DataCase, async: false

  alias AshPki.EnrollmentToken

  @enroller AshPki.Actors.system(:enroller)

  defp valid_until, do: DateTime.utc_now() |> DateTime.add(3600, :second)

  test "mint stores only a hash and returns the plaintext via metadata" do
    {:ok, token} = EnrollmentToken.mint(:device, "serial-001", valid_until(), actor: @enroller)

    plaintext = Ash.Resource.get_metadata(token, :plaintext_token)
    assert is_binary(plaintext)
    assert byte_size(plaintext) > 32
    refute plaintext == token.token_hash

    expected_hash =
      :crypto.hash(:sha256, plaintext) |> Base.encode16(case: :lower)

    assert token.token_hash == expected_hash
  end

  test "mint produces unique plaintext on each call" do
    {:ok, a} = EnrollmentToken.mint(:device, "a", valid_until(), actor: @enroller)
    {:ok, b} = EnrollmentToken.mint(:device, "b", valid_until(), actor: @enroller)

    assert Ash.Resource.get_metadata(a, :plaintext_token) !=
             Ash.Resource.get_metadata(b, :plaintext_token)

    assert a.token_hash != b.token_hash
  end

  test "find_by_plaintext locates the token by its hash" do
    {:ok, token} = EnrollmentToken.mint(:device, "serial-002", valid_until(), actor: @enroller)
    plaintext = Ash.Resource.get_metadata(token, :plaintext_token)

    assert {:ok, found} = EnrollmentToken.find_by_plaintext(plaintext, actor: @enroller)
    assert found.id == token.id
  end

  test "find_by_plaintext returns error for an unknown token" do
    assert {:error, _} = EnrollmentToken.find_by_plaintext("nope", actor: @enroller)
  end

  test "consume stamps used_at" do
    {:ok, token} = EnrollmentToken.mint(:device, "serial-003", valid_until(), actor: @enroller)
    refute token.used_at

    {:ok, consumed} = EnrollmentToken.consume(token, actor: @enroller)
    assert %DateTime{} = consumed.used_at
  end

  test "consume refuses a token that was already used" do
    {:ok, token} = EnrollmentToken.mint(:device, "serial-004", valid_until(), actor: @enroller)
    {:ok, consumed} = EnrollmentToken.consume(token, actor: @enroller)

    # Both the stale struct from before the claim and the fresh one fail.
    for attempt <- [token, consumed] do
      assert {:error, %Ash.Error.Invalid{errors: [%Ash.Error.Changes.StaleRecord{}]}} =
               EnrollmentToken.consume(attempt, actor: @enroller)
    end

    {:ok, stored} = Ash.get(EnrollmentToken, token.id, actor: @enroller)
    assert stored.used_at == consumed.used_at
  end

  test "consume refuses an expired token" do
    past = DateTime.add(DateTime.utc_now(), -1, :second)
    {:ok, token} = EnrollmentToken.mint(:device, "serial-005", past, actor: @enroller)

    assert {:error, %Ash.Error.Invalid{errors: [%Ash.Error.Changes.StaleRecord{}]}} =
             EnrollmentToken.consume(token, actor: @enroller)

    {:ok, stored} = Ash.get(EnrollmentToken, token.id, actor: @enroller)
    assert stored.used_at == nil
  end

  test "of many concurrent consumes of one token exactly one succeeds" do
    for round <- 1..20 do
      {:ok, token} =
        EnrollmentToken.mint(:device, "race-#{round}", valid_until(), actor: @enroller)

      results =
        1..16
        |> Task.async_stream(fn _ -> EnrollmentToken.consume(token, actor: @enroller) end,
          max_concurrency: 16
        )
        |> Enum.map(fn {:ok, result} -> result end)

      assert Enum.count(results, &match?({:ok, _}, &1)) == 1
    end
  end

  describe "policies" do
    test "no actor and unrelated actors are forbidden" do
      for opts <- [[], [actor: %{role: :user}], [actor: AshPki.Actors.system(:issuer)]] do
        assert {:error, %Ash.Error.Forbidden{}} =
                 EnrollmentToken.mint(:device, "nope", valid_until(), %{}, opts)

        assert {:error, %Ash.Error.Forbidden{}} = Ash.read(EnrollmentToken, opts)
      end
    end

    test "consume is forbidden without the enroller or an admin" do
      {:ok, token} = EnrollmentToken.mint(:device, "guarded", valid_until(), actor: @enroller)

      assert {:error, %Ash.Error.Forbidden{}} = EnrollmentToken.consume(token)
      assert {:ok, _} = EnrollmentToken.consume(token, actor: AshPki.Actors.admin())
    end
  end
end
