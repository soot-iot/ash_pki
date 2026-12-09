defmodule AshPki.OutputDir do
  @moduledoc """
  Keeps the directories the mix tasks write key material into out of
  version control.

  `mix ash_pki.init --out priv/pki` leaves a server key, and with
  ETS-backed resources the CA keys (`ash_pki.json`), in a directory
  inside the project; `mix ash_pki.gen.cert` adds a private key per
  certificate. `keep_out_of_git/2` writes a `.gitignore` into such a
  directory so that none of it is committed by a `git add .`:

      AshPki.OutputDir.keep_out_of_git("priv/pki", :all)   # ignore the whole directory
      AshPki.OutputDir.keep_out_of_git("priv/certs", :keys) # ignore `*.key.pem`

  An existing `.gitignore` in the directory is left as it is, so the
  rules are yours to change, and nothing is written when the directory
  is the project root. The certificates under `:all` are not secret,
  but nothing in the directory has to be committed either: the CAs and
  certificates are rows in the database, and the files can be written
  again with `mix ash_pki.init`.
  """

  @all """
  # Written by ash_pki. This directory holds private keys (and, when
  # devices are seeded, their bootstrap keys and enrollment tokens).
  # Nothing in it belongs in version control: the certificates are in
  # the database and `mix ash_pki.init` writes the files again.
  *
  """

  @keys """
  # Written by ash_pki: the private keys of the certificates issued here.
  *.key.pem
  """

  @doc """
  Write a `.gitignore` into `dir` unless it has one. `:all` ignores
  everything in the directory, `:keys` the `*.key.pem` files.

  Returns `:written`, or `:kept` when nothing was written.
  """
  @spec keep_out_of_git(Path.t(), :all | :keys) :: :written | :kept
  def keep_out_of_git(dir, what) when what in [:all, :keys] do
    path = Path.join(dir, ".gitignore")

    if File.exists?(path) or Path.expand(dir) == File.cwd!() do
      :kept
    else
      File.write!(path, if(what == :all, do: @all, else: @keys))
      :written
    end
  end
end
