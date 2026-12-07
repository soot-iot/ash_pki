if Code.ensure_loaded?(Credo.Check) do
  defmodule AshPki.Credo.NoAuthorizeFalse do
    @moduledoc """
    Credo check that flags `authorize?: false` in production code.

    `authorize?: false` bypasses Ash policies. The check allows it only
    under `test/`, `priv/repo/seeds/`, `scripts/` and `lib/**/demo/`, and
    on a line tagged with `# authorize-bypass: <reason>` (on the line
    itself or the line directly above). Everywhere else pass an explicit
    actor, e.g. `AshPki.Actors.system/1` or the caller's user or device.

    ## Using it

    The module is compiled as part of `ash_pki` whenever `credo` is
    among the project's dependencies, so a project that depends on
    `ash_pki` only has to list it in `.credo.exs`. No `requires:` entry
    and no copy of the file are needed:

        # .credo.exs
        checks: %{
          enabled: [
            {AshPki.Credo.NoAuthorizeFalse, []},
            # ...
          ]
        }

    If `credo` was added to a project after `ash_pki` had been compiled,
    run `mix deps.compile ash_pki --force` once.
    """

    use Credo.Check,
      base_priority: :high,
      category: :warning,
      explanations: [
        check: """
        `authorize?: false` bypasses Ash policies. Replace with an
        explicit actor:

            # before:
            Ash.read(Resource, authorize?: false)

            # after:
            Ash.read(Resource, actor: MyApp.Actors.system(:registry_sync))

        If the bypass is genuinely necessary (bootstrap path before any
        actor exists, schema migration script, etc.), tag the line or the
        line above it:

            # authorize-bypass: bootstrap loader runs before actor module compiles
            Ash.read(Resource, authorize?: false)

        The reason is required.
        """
      ]

    @bypass ~r/authorize\?\s*:\s*false/
    @tag ~r/#\s*authorize-bypass\s*:\s*\S/

    @impl true
    def run(%SourceFile{} = source_file, params \\ []) do
      if path_allowed?(source_file.filename) do
        []
      else
        issue_meta = IssueMeta.for(source_file, params)

        source_file
        |> SourceFile.source()
        |> String.split("\n")
        |> Enum.with_index(1)
        |> Enum.reduce(
          %{in_heredoc?: false, previous: "", issues: []},
          &check_line(&1, &2, issue_meta)
        )
        |> Map.fetch!(:issues)
        |> Enum.reverse()
      end
    end

    defp check_line({line, line_no}, state, issue_meta) do
      flagged? =
        not state.in_heredoc? and Regex.match?(@bypass, line) and
          not Regex.match?(@tag, line) and not tag_only_line?(state.previous)

      %{
        in_heredoc?:
          if(heredoc_boundary?(line), do: not state.in_heredoc?, else: state.in_heredoc?),
        previous: line,
        issues:
          if(flagged?,
            do: [issue_for(issue_meta, line_no, line) | state.issues],
            else: state.issues
          )
      }
    end

    # A comment line carrying the tag excuses the line below it.
    defp tag_only_line?(line) do
      String.starts_with?(String.trim_leading(line), "#") and Regex.match?(@tag, line)
    end

    # A line that opens or closes a heredoc (an odd number of triple
    # quotes). Docs routinely show the bypass in examples; those are not
    # calls.
    defp heredoc_boundary?(line) do
      line |> String.split("\"\"\"") |> length() |> rem(2) == 0
    end

    defp path_allowed?(nil), do: false

    defp path_allowed?(path) do
      Enum.any?(
        [~r{(^|/)test/}, ~r{(^|/)priv/repo/seeds/}, ~r{(^|/)scripts/}, ~r{/demo/}],
        &Regex.match?(&1, path)
      )
    end

    defp issue_for(issue_meta, line_no, line) do
      format_issue(
        issue_meta,
        message:
          "authorize?: false bypasses Ash policies — pass an explicit actor, or tag with `# authorize-bypass: <reason>`",
        line_no: line_no,
        trigger: String.trim(line)
      )
    end
  end
end
