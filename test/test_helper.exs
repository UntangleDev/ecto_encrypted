database_url = System.get_env("DATABASE_URL")

ExUnit.start(exclude: if(database_url, do: [], else: [integration: true]))
Logger.configure(level: :warning)

Application.put_env(
  :ecto_encrypted,
  :keys,
  %{
    1 => {Encrypted.TestKeys, :key_one, []},
    2 => {Encrypted.TestKeys, :key_two, []}
  }
)

Application.put_env(:ecto_encrypted, :active_key_id, 2)

if database_url do
  repo_config =
    database_url
    |> Ecto.Repo.Supervisor.parse_url()
    |> Keyword.merge(pool_size: 4)

  Application.put_env(
    :ecto_encrypted,
    Encrypted.TestRepo,
    repo_config
  )

  {:ok, _pid} = Encrypted.TestRepo.start_link()
end
