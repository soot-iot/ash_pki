defmodule AshPki.Credo.NoAuthorizeFalseTest do
  use Credo.Test.Case, async: true

  alias AshPki.Credo.NoAuthorizeFalse

  # Credo is a `runtime: false` dependency; its source-file services
  # have to be running for `to_source_file/2`.
  setup_all do
    {:ok, _} = Application.ensure_all_started(:credo)
    :ok
  end

  # Assembled at runtime so this file does not contain the pattern on a
  # line of its own source (it lives under test/ anyway).
  @bypass "authorize?: " <> "false"

  defp check(source, filename \\ "lib/my_app/thing.ex") do
    source
    |> to_source_file(filename)
    |> run_check(NoAuthorizeFalse)
  end

  test "flags a bypass in library code" do
    """
    defmodule MyApp.Thing do
      def all, do: Ash.read!(MyApp.Resource, #{@bypass})
    end
    """
    |> check()
    |> assert_issue(fn issue ->
      assert issue.line_no == 2
      assert issue.message =~ "bypasses Ash policies"
    end)
  end

  test "flags every occurrence" do
    """
    defmodule MyApp.Thing do
      def a, do: Ash.read!(A, #{@bypass})
      def b, do: Ash.read!(B, authorize?:   false)
    end
    """
    |> check()
    |> assert_issues(fn issues -> assert length(issues) == 2 end)
  end

  test "accepts an explicit actor" do
    """
    defmodule MyApp.Thing do
      def all, do: Ash.read!(MyApp.Resource, actor: MyApp.Actors.system(:sync))
    end
    """
    |> check()
    |> refute_issues()
  end

  test "accepts a tagged line and a line below a tag comment" do
    """
    defmodule MyApp.Thing do
      def a, do: Ash.read!(A, #{@bypass}) # authorize-bypass: bootstrap
      # authorize-bypass: runs before any actor exists
      def b, do: Ash.read!(B, #{@bypass})
    end
    """
    |> check()
    |> refute_issues()
  end

  test "a tag without a reason, or two lines up, does not excuse" do
    """
    defmodule MyApp.Thing do
      # authorize-bypass:
      def a, do: Ash.read!(A, #{@bypass})
      # authorize-bypass: too far away
      def unrelated, do: :ok
      def b, do: Ash.read!(B, #{@bypass})
    end
    """
    |> check()
    |> assert_issues(fn issues -> assert Enum.map(issues, & &1.line_no) == [3, 6] end)
  end

  test "ignores examples in heredoc documentation" do
    ~s'''
    defmodule MyApp.Thing do
      @moduledoc """
      Do not write `Ash.read!(A, #{@bypass})`.
      """
      def a, do: :ok
    end
    '''
    |> check()
    |> refute_issues()
  end

  test "allows tests, seeds, scripts and demo code" do
    source = """
    defmodule Anything do
      def a, do: Ash.read!(A, #{@bypass})
    end
    """

    for path <- [
          "test/support/factories.ex",
          "apps/core/test/core_test.exs",
          "priv/repo/seeds/dev.exs",
          "scripts/backfill.exs",
          "lib/my_app/demo/seed.ex"
        ] do
      source |> check(path) |> refute_issues()
    end
  end
end
