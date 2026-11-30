defmodule Encrypted.TestKeys do
  @moduledoc false

  @key_one String.duplicate("10", 32)
  @key_two String.duplicate("20", 32)

  def key_one, do: @key_one
  def key_two, do: @key_two
end

defmodule Encrypted.TestRecordV1 do
  use Ecto.Schema

  @keys %{
    1 => {Encrypted.TestKeys, :key_one, []},
    2 => {Encrypted.TestKeys, :key_two, []}
  }

  schema "ecto_encrypted_records" do
    field(:secret, Encrypted,
      keys: @keys,
      active_key_id: 1,
      redact: true
    )

    field(:category, :string)
  end
end

defmodule Encrypted.TestRecordV2 do
  use Ecto.Schema

  @keys %{
    1 => {Encrypted.TestKeys, :key_one, []},
    2 => {Encrypted.TestKeys, :key_two, []}
  }

  schema "ecto_encrypted_records" do
    field(:secret, Encrypted,
      keys: @keys,
      active_key_id: 2,
      redact: true
    )

    field(:category, :string)
  end
end

defmodule Encrypted.TestRecordV2Only do
  use Ecto.Schema

  schema "ecto_encrypted_records" do
    field(:secret, Encrypted,
      keys: %{2 => {Encrypted.TestKeys, :key_two, []}},
      active_key_id: 2,
      redact: true
    )

    field(:category, :string)
  end
end

defmodule Encrypted.OtherTableRecord do
  use Ecto.Schema

  schema "other_encrypted_records" do
    field(:secret, Encrypted,
      keys: %{1 => {Encrypted.TestKeys, :key_one, []}},
      active_key_id: 1,
      redact: true
    )
  end
end

defmodule Encrypted.OtherColumnRecord do
  use Ecto.Schema

  schema "ecto_encrypted_records" do
    field(:other_secret, Encrypted,
      keys: %{1 => {Encrypted.TestKeys, :key_one, []}},
      active_key_id: 1,
      redact: true
    )
  end
end

defmodule Encrypted.ContextPreservingRecord do
  use Ecto.Schema

  schema "renamed_encrypted_records" do
    field(:renamed_secret, Encrypted,
      keys: %{1 => {Encrypted.TestKeys, :key_one, []}},
      active_key_id: 1,
      key_context: {"ecto_encrypted_records", "secret"},
      redact: true
    )
  end
end

defmodule Encrypted.DefaultConfigRecord do
  use Ecto.Schema

  schema "default_config_records" do
    field(:secret, Encrypted, redact: true)
  end
end

defmodule Encrypted.ExplicitlyUnredactedRecord do
  use Ecto.Schema

  schema "explicitly_unredacted_records" do
    field(:secret, Encrypted,
      keys: %{1 => {Encrypted.TestKeys, :key_one, []}},
      active_key_id: 1,
      redact: false
    )
  end
end

defmodule Encrypted.NoPrimaryKeyRecord do
  use Ecto.Schema

  @primary_key false
  schema "no_primary_key_records" do
    field(:secret, Encrypted,
      keys: %{1 => {Encrypted.TestKeys, :key_one, []}},
      active_key_id: 1,
      redact: true
    )
  end
end

defmodule Encrypted.PlainRecord do
  use Ecto.Schema

  schema "plain_records" do
    field(:secret, :binary)
  end
end

defmodule Encrypted.CustomSourceRecord do
  use Ecto.Schema

  schema "ecto_encrypted_records" do
    field(:email, Encrypted,
      source: :secret,
      keys: %{1 => {Encrypted.TestKeys, :key_one, []}},
      active_key_id: 1,
      redact: true
    )
  end
end

defmodule Encrypted.PrefixedRecordV1 do
  use Ecto.Schema

  @schema_prefix "ecto_encrypted_tenant_a"
  schema "ecto_encrypted_records" do
    field(:secret, Encrypted,
      keys: %{
        1 => {Encrypted.TestKeys, :key_one, []},
        2 => {Encrypted.TestKeys, :key_two, []}
      },
      active_key_id: 1,
      redact: true
    )

    field(:category, :string)
  end
end

defmodule Encrypted.PrefixedRecordV2 do
  use Ecto.Schema

  @schema_prefix "ecto_encrypted_tenant_a"
  schema "ecto_encrypted_records" do
    field(:secret, Encrypted,
      keys: %{
        1 => {Encrypted.TestKeys, :key_one, []},
        2 => {Encrypted.TestKeys, :key_two, []}
      },
      active_key_id: 2,
      redact: true
    )

    field(:category, :string)
  end
end

defmodule Encrypted.EmbeddedTestRecord do
  use Ecto.Schema

  embedded_schema do
    field(:name, :string)
  end
end
