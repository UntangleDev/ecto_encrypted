defmodule Encrypted.Key do
  @moduledoc false

  alias Encrypted.{Error, Packing}

  @key_bytes 32
  @hex_key_bytes @key_bytes * 2
  @hkdf_salt :crypto.hash(:sha384, "ecto_encrypted/hkdf-salt/v1")
  @key_domain "ecto_encrypted/field-key/v1"

  @type source ::
          :default
          | binary()
          | {:system, binary()}
          | {module(), atom(), list()}
          | (-> binary())

  @spec derive!(binary(), String.Chars.t(), String.Chars.t()) :: binary()
  def derive!(master_key, table, field) do
    table = Packing.context_part!(table, :table)
    field = Packing.context_part!(field, :field)
    master_key = decode!(master_key, "master key")

    derive_normalized!(master_key, {table, field})
  end

  @spec derive_normalized!(binary(), {binary(), binary()}) :: binary()
  def derive_normalized!(master_key, {table, field})
      when is_binary(master_key) and byte_size(master_key) == @key_bytes and
             is_binary(table) and is_binary(field) do
    info = Packing.pack([@key_domain, table, field])
    hkdf_sha384(master_key, @hkdf_salt, info, @key_bytes)
  end

  @spec valid_source_shape?(term()) :: boolean()
  def valid_source_shape?(:default), do: true
  def valid_source_shape?(key) when is_binary(key), do: true

  def valid_source_shape?({:system, variable}) when is_binary(variable) and variable != "",
    do: true

  def valid_source_shape?({module, function, arguments})
      when is_atom(module) and is_atom(function) and is_list(arguments),
      do: true

  def valid_source_shape?(resolver) when is_function(resolver, 0), do: true
  def valid_source_shape?(_source), do: false

  @spec resolve!(source()) :: binary()
  def resolve!(:default) do
    case Application.fetch_env(:ecto_encrypted, :master_key) do
      {:ok, :default} ->
        raise Error,
          reason: :invalid_key_source,
          message:
            "config :ecto_encrypted, :master_key cannot be :default; " <>
              "configure a key, {:system, name}, a zero-arity function, or an MFA tuple"

      {:ok, source} ->
        resolve!(source)

      :error ->
        raise Error,
          reason: :invalid_key_source,
          message: "missing master key; set config :ecto_encrypted, :master_key at runtime"
    end
  end

  def resolve!({:system, variable}) when is_binary(variable) and variable != "" do
    case System.fetch_env(variable) do
      {:ok, key} ->
        decode!(key, "master key from #{variable}")

      :error ->
        raise Error,
          reason: {:environment_variable_missing, variable},
          message:
            "environment variable #{variable} is not set; restore it before using the field"
    end
  end

  def resolve!({module, function, arguments})
      when is_atom(module) and is_atom(function) and is_list(arguments) do
    module
    |> apply(function, arguments)
    |> decode!("master key returned by #{inspect(module)}.#{function}/#{length(arguments)}")
  end

  def resolve!(resolver) when is_function(resolver, 0) do
    resolver.()
    |> decode!("master key returned by zero-arity function")
  end

  def resolve!(key) when is_binary(key), do: decode!(key, "master key")

  def resolve!(_source) do
    raise Error,
      reason: :invalid_key_source,
      message:
        "invalid master key source; configure a key, {:system, name}, " <>
          "a zero-arity function, or an MFA tuple"
  end

  @spec decode!(term(), binary()) :: binary()
  def decode!(key, label \\ "key")

  def decode!(key, _label) when is_binary(key) and byte_size(key) == @key_bytes, do: key

  def decode!(key, label) when is_binary(key) and byte_size(key) == @hex_key_bytes do
    case Base.decode16(key, case: :mixed) do
      {:ok, decoded} ->
        decoded

      :error ->
        raise Error,
          reason: :invalid_key,
          message: "#{label} must be 32 raw bytes or exactly 64 hexadecimal digits"
    end
  end

  def decode!(_key, label) do
    raise Error,
      reason: :invalid_key,
      message: "#{label} must be 32 raw bytes or exactly 64 hexadecimal digits"
  end

  @spec raw!(term(), binary()) :: binary()
  def raw!(key, _label) when is_binary(key) and byte_size(key) == @key_bytes, do: key

  def raw!(_key, label) do
    raise Error,
      reason: :invalid_key,
      message: "#{label} must be exactly 32 raw bytes"
  end

  # RFC 5869 HKDF-Extract followed by HKDF-Expand. The current output is shorter
  # than SHA-384, so one expansion block is sufficient.
  defp hkdf_sha384(input_key_material, salt, info, length) when length <= 48 do
    pseudorandom_key = :crypto.mac(:hmac, :sha384, salt, input_key_material)
    block = :crypto.mac(:hmac, :sha384, pseudorandom_key, info <> <<1>>)
    binary_part(block, 0, length)
  end
end
