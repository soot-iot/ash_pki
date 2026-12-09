defmodule AshPki.OutputDirTest do
  use ExUnit.Case, async: true

  alias AshPki.OutputDir

  setup do
    dir = Path.join(System.tmp_dir!(), "ash_pki_out_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)
    {:ok, dir: dir}
  end

  defp ignored?(dir, file) do
    {_, 0} = System.cmd("git", ["init", "-q", dir])
    path = Path.join(dir, file)
    if not File.exists?(path), do: File.write!(path, "x")
    {_, status} = System.cmd("git", ["-C", dir, "check-ignore", "-q", file])
    status == 0
  end

  test ":all ignores everything in the directory, itself included", %{dir: dir} do
    assert OutputDir.keep_out_of_git(dir, :all) == :written

    assert ignored?(dir, "server_key.pem")
    assert ignored?(dir, "root_ca.pem")
    assert ignored?(dir, ".gitignore")
  end

  test ":all covers subdirectories", %{dir: dir} do
    OutputDir.keep_out_of_git(dir, :all)
    File.mkdir_p!(Path.join(dir, "devices/DEMO-0001"))
    assert ignored?(dir, "devices/DEMO-0001/enrollment_token")
  end

  test ":keys ignores the private keys and nothing else", %{dir: dir} do
    assert OutputDir.keep_out_of_git(dir, :keys) == :written

    assert ignored?(dir, "broker.key.pem")
    refute ignored?(dir, "broker.cert.pem")
    refute ignored?(dir, ".gitignore")
  end

  test "an existing .gitignore is the operator's", %{dir: dir} do
    File.write!(Path.join(dir, ".gitignore"), "mine\n")
    assert OutputDir.keep_out_of_git(dir, :all) == :kept
    assert File.read!(Path.join(dir, ".gitignore")) == "mine\n"
  end

  test "nothing is written into the project root" do
    refute File.read!(".gitignore") =~ ~r/^\*$/m
    before = File.read!(".gitignore")
    assert OutputDir.keep_out_of_git(".", :all) == :kept
    assert OutputDir.keep_out_of_git(File.cwd!(), :keys) == :kept
    assert File.read!(".gitignore") == before
  end
end
