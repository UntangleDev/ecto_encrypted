defmodule Encrypted do
  @moduledoc """
  Authenticated, non-deterministic encryption for binary Ecto fields.

  Each field uses AES-256-GCM with a fresh 96-bit IV. The authentication data
  binds each ciphertext to its table and storage column. Moving a ciphertext to
  another table or column therefore causes `Encrypted.Error` during
  load.

  Declare the type directly and make an explicit redaction decision. The secure
  choice is `redact: true`:

      field :email, Encrypted, redact: true

  Configure a runtime key ring and one active write key:

      config :ecto_encrypted,
        keys: %{
          1 => {:system, "FIELD_ENCRYPTION_KEY_V1"},
          2 => {:system, "FIELD_ENCRYPTION_KEY_V2"}
        },
        active_key_id: 2

  Encryption always uses the active key ID. Decryption selects a configured key
  by the ID stored in the envelope. `nil` passes through unchanged.

  This package does not make encrypted values queryable. Store an
  `ecto_blind_search` index beside the encrypted field when the application
  needs equality or bounded-prefix queries.

  Schema compilation fails when a field omits `:redact`. An application can
  set `redact: false` to allow plaintext in Ecto's derived `Inspect` output.
  This option does not control logs that inspect or interpolate plaintext
  directly.
  """

  use Ecto.ParameterizedType

  alias Encrypted.{Key, KeyRing, Params, Runtime, SchemaCheck}

  @type key_source ::
          :default
          | binary()
          | {:system, binary()}
          | {module(), atom(), list()}
          | (-> binary())

  @type option ::
          {:keys, %{optional(byte()) => key_source()}}
          | {:active_key_id, byte()}
          | {:key_context, {String.Chars.t(), String.Chars.t()}}
          | {:redact, boolean()}

  @custom_options [:keys, :active_key_id, :key_context]

  # Ecto passes every field option to a parameterized type and skips its normal
  # allowlist. Keeping an explicit list catches misspellings. A new Ecto field
  # option must be reviewed and added here before applications can use it.
  @ecto_field_options [
    :autogenerate,
    :default,
    :defaults,
    :field,
    :foreign_key,
    :load_in_query,
    :on_replace,
    :on_writable_violation,
    :primary_key,
    :read_after_writes,
    :redact,
    :references,
    :schema,
    :skip_default_validation,
    :source,
    :type,
    :virtual,
    :where,
    :writable
  ]

  @doc """
  Generates a cryptographically random 32-byte master key as 64 lowercase
  hexadecimal digits.

  ## Example

      iex> key = Encrypted.generate_key()
      iex> byte_size(key)
      64
      iex> key =~ ~r/\\A[0-9a-f]{64}\\z/
      true
  """
  @spec generate_key() :: binary()
  def generate_key do
    32
    |> :crypto.strong_rand_bytes()
    |> Base.encode16(case: :lower)
  end

  @doc """
  Derives the raw 32-byte key for one table and storage column.

  Applications normally let the Ecto type derive this key. This function
  exists for format verification and controlled migrations.

  ## Example

      iex> master_key = String.duplicate("00", 32)
      iex> field_key = Encrypted.derive_key(master_key, "users", "email")
      iex> byte_size(field_key)
      32
  """
  @spec derive_key(binary(), String.Chars.t(), String.Chars.t()) :: binary()
  def derive_key(master_key, table, field), do: Key.derive!(master_key, table, field)

  @impl Ecto.ParameterizedType
  @spec init(keyword()) :: Params.t()
  def init(options) when is_list(options) do
    unless Keyword.keyword?(options) do
      raise ArgumentError, "encrypted field options must be a keyword list"
    end

    validate_options!(options)

    schema = Keyword.fetch!(options, :schema)
    field = Keyword.fetch!(options, :field)

    unless is_atom(schema) and is_atom(field) do
      raise ArgumentError, "encrypted fields require atom :schema and :field options"
    end

    reject_embedded_schema!(schema)
    validate_supported_field_options!(schema, field, options)
    validate_redaction!(schema, field, options)

    {keys, active_key_id} = validate_key_ring_options!(schema, field, options)
    key_context = validate_key_context!(Keyword.get(options, :key_context))

    register_schema_check(schema)

    %Params{
      schema: schema,
      field: field,
      keys: keys,
      active_key_id: active_key_id,
      key_context: key_context
    }
  end

  def init(_options) do
    raise ArgumentError, "encrypted field options must be a keyword list"
  end

  @impl Ecto.ParameterizedType
  @spec type(Params.t()) :: :binary
  def type(_params), do: :binary

  @impl Ecto.ParameterizedType
  @spec cast(term(), Params.t()) :: {:ok, binary() | nil} | :error
  def cast(nil, _params), do: {:ok, nil}
  def cast(value, _params) when is_binary(value), do: {:ok, value}
  def cast(_value, _params), do: :error

  @impl Ecto.ParameterizedType
  @spec dump(term(), function(), Params.t()) :: {:ok, binary() | nil} | :error
  def dump(nil, _dumper, _params), do: {:ok, nil}

  def dump(value, _dumper, params) when is_binary(value),
    do: {:ok, Runtime.encrypt!(value, params)}

  def dump(_value, _dumper, _params), do: :error

  @impl Ecto.ParameterizedType
  @spec load(term(), function(), Params.t()) :: {:ok, binary() | nil} | :error
  def load(nil, _loader, _params), do: {:ok, nil}

  def load(value, _loader, params) when is_binary(value) do
    {:ok, Runtime.decrypt!(value, params)}
  end

  def load(_value, _loader, _params), do: :error

  @impl Ecto.ParameterizedType
  @spec format(Params.t()) :: binary()
  def format(_params), do: "encrypted binary"

  @impl Ecto.ParameterizedType
  @spec embed_as(atom(), Params.t()) :: no_return()
  def embed_as(_format, _params) do
    raise ArgumentError,
          "Encrypted does not support embedded schemas or Ecto.Type.embedded_dump/3; " <>
            "store the encrypted value in a database :binary field"
  end

  defp validate_options!(options) do
    case Keyword.keys(options) -- (@custom_options ++ @ecto_field_options) do
      [] -> :ok
      unknown -> raise ArgumentError, "unknown encrypted field options: #{inspect(unknown)}"
    end
  end

  defp validate_supported_field_options!(schema, field, options) do
    if Keyword.get(options, :primary_key) not in [nil, false] do
      raise ArgumentError,
            "Encrypted does not support primary_key: true on #{inspect(schema)}.#{field}; " <>
              "non-deterministic encryption cannot be queried by equality"
    end

    if Keyword.get(options, :virtual) not in [nil, false] do
      raise ArgumentError,
            "Encrypted does not support virtual: true on #{inspect(schema)}.#{field}; " <>
              "store encrypted values in a database :binary field"
    end

    # Ecto validates non-nil defaults by calling Ecto.Type.dump/2 during schema
    # compilation, before schema.__schema__/1 exists and before runtime keys are
    # available. Reject non-nil defaults here with a clear compile-time error.
    if not is_nil(Keyword.get(options, :default)) do
      raise ArgumentError,
            "encrypted field #{inspect(schema)}.#{field} does not support a non-nil :default; " <>
              "assign default plaintext in a changeset instead"
    end
  end

  defp validate_key_ring_options!(schema, field, options) do
    case {Keyword.fetch(options, :keys), Keyword.fetch(options, :active_key_id)} do
      {:error, :error} ->
        {:default, :default}

      {{:ok, keys}, {:ok, active_key_id}} ->
        KeyRing.validate_keys!(keys)
        KeyRing.validate_key_id!(active_key_id)

        unless Map.has_key?(keys, active_key_id) do
          raise ArgumentError,
                "encrypted field active_key_id #{active_key_id} is absent from the declared keys"
        end

        {keys, active_key_id}

      {{:ok, _keys}, :error} ->
        raise ArgumentError,
              "encrypted field #{inspect(schema)}.#{field} declares :keys without :active_key_id; " <>
                "set both options or configure the key ring at runtime"

      {:error, {:ok, _active_key_id}} ->
        raise ArgumentError,
              "encrypted field #{inspect(schema)}.#{field} declares :active_key_id without :keys; " <>
                "set both options or configure the key ring at runtime"
    end
  end

  defp validate_key_context!(nil), do: nil

  defp validate_key_context!({table, field}) do
    {
      validate_context_part!(table, :table),
      validate_context_part!(field, :field)
    }
  end

  defp validate_key_context!(_key_context) do
    raise ArgumentError, "encrypted field key_context must be a {table, field} tuple"
  end

  defp validate_context_part!(value, part) do
    unless String.Chars.impl_for(value) do
      raise ArgumentError, "encrypted field key_context #{part} must implement String.Chars"
    end

    normalized = to_string(value)

    if normalized == "" do
      raise ArgumentError, "encrypted field key_context #{part} cannot be empty"
    end

    normalized
  end

  defp validate_redaction!(schema, field, options) do
    case Keyword.fetch(options, :redact) do
      {:ok, redact?} when is_boolean(redact?) ->
        :ok

      {:ok, redact} ->
        raise ArgumentError,
              "encrypted field redact must be true or false, got: #{inspect(redact)}"

      :error ->
        raise ArgumentError,
              "encrypted field #{inspect(schema)}.#{field} must set redact: true or " <>
                "redact: false; use false only to allow plaintext in Ecto Inspect output"
    end
  end

  defp reject_embedded_schema!(schema) do
    embedded_compiling? =
      Module.open?(schema) and
        not is_nil(Module.get_attribute(schema, :ecto_schema_defined)) and
        not schema_has_metadata_field?(schema)

    embedded_compiled? =
      not Module.open?(schema) and
        Code.ensure_loaded?(schema) and
        function_exported?(schema, :__schema__, 1) and
        is_nil(schema.__schema__(:source))

    if embedded_compiling? or embedded_compiled? do
      raise ArgumentError,
            "Encrypted does not support fields in embedded schemas; " <>
              "store the encrypted value in a database :binary field"
    end
  end

  defp register_schema_check(schema) do
    if Module.open?(schema) and
         SchemaCheck not in List.wrap(Module.get_attribute(schema, :after_compile)) do
      Module.put_attribute(schema, :after_compile, SchemaCheck)
    end
  end

  # Ecto adds __meta__ only to database-backed schemas. That field is present
  # before Ecto initializes user fields across the supported version range.
  defp schema_has_metadata_field?(schema) do
    schema
    |> Module.get_attribute(:ecto_struct_fields)
    |> List.wrap()
    |> Enum.any?(&match?({:__meta__, _metadata}, &1))
  end
end
