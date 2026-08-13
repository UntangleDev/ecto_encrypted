defmodule Encrypted.TestRepo do
  @moduledoc false

  use Ecto.Repo,
    otp_app: :ecto_encrypted,
    adapter: Ecto.Adapters.Postgres
end
