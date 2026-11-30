defmodule Encrypted.KeyRing do
  @moduledoc false

  alias Encrypted.{Error, Key, Params}

  # Normal field loads and dumps read only the single key ID they need. Check
  # that the runtime ring is a non-empty map here instead of scanning unrelated
  # entries on every row.
  @spec keys!(Params.t()) :: %{byte() => Key.source()}
  def keys!(%Params{keys: :default}) do
    case Application.fetch_env(:ecto_encrypted, :keys) do
      {:ok, keys} when is_map(keys) and map_size(keys) > 0 ->
        keys

      {:ok, _invalid} ->
        raise Error,
          reason: :invalid_key_ring,
          message:
            "invalid key ring; set config :ecto_encrypted, :keys to a non-empty map " <>
              "of integer IDs from 0 through 255 to runtime key sources"

      :error ->
        raise Error,
          reason: :missing_key_ring,
          message:
            "missing key ring; set config :ecto_encrypted, :keys to a map of key IDs to runtime key sources"
    end
  end

  def keys!(%Params{keys: keys}), do: keys

  # Rotation resolves the entire ring once before scanning rows. Validate every
  # runtime entry up front so misconfiguration stops the run before writes begin.
  @spec all_keys!(Params.t()) :: %{byte() => Key.source()}
  def all_keys!(%Params{keys: :default} = params) do
    keys = keys!(params)

    Enum.each(keys, fn {key_id, source} ->
      unless is_integer(key_id) and key_id in 0..255 do
        raise Error,
          reason: :invalid_key_ring,
          message:
            "invalid key ring; config :ecto_encrypted, :keys must use integer IDs " <>
              "from 0 through 255"
      end

      unless Key.valid_source_shape?(source) do
        raise Error,
          reason: :invalid_key_source,
          message:
            "invalid master key source for key ID #{key_id}; configure a key, " <>
              "{:system, name}, a zero-arity function, or an MFA tuple"
      end
    end)

    keys
  end

  def all_keys!(%Params{keys: keys}), do: keys

  @spec active_key_id!(Params.t(), map()) :: byte()
  def active_key_id!(%Params{active_key_id: :default}, keys) do
    case Application.fetch_env(:ecto_encrypted, :active_key_id) do
      {:ok, key_id} ->
        validate_runtime_active_key_id!(key_id, keys)

      :error ->
        raise Error,
          reason: :missing_active_key_id,
          message:
            "missing active key ID; set config :ecto_encrypted, :active_key_id before encrypting data"
    end
  end

  def active_key_id!(%Params{active_key_id: key_id}, _keys), do: key_id

  @spec fetch!(map(), byte(), binary() | nil) :: Key.source()
  def fetch!(keys, key_id, location \\ nil) do
    case Map.fetch(keys, key_id) do
      {:ok, source} ->
        source

      :error ->
        raise Error,
          reason: {:unknown_key_id, key_id},
          message:
            "encrypted field envelope#{location_suffix(location)} references key ID #{key_id}, " <>
              "but that key is not configured; restore key ID #{key_id} before loading this field"
    end
  end

  @spec validate_keys!(term()) :: map()
  def validate_keys!(keys) when is_map(keys) and map_size(keys) > 0 do
    Enum.each(keys, fn {key_id, source} ->
      validate_key_id!(key_id)
      validate_key_source!(key_id, source)
    end)

    keys
  end

  def validate_keys!(_keys) do
    raise ArgumentError,
          "encrypted field keys must be a non-empty map of integer IDs from 0 through 255"
  end

  @spec validate_key_id!(term()) :: :ok
  def validate_key_id!(key_id) when is_integer(key_id) and key_id in 0..255, do: :ok

  def validate_key_id!(_key_id) do
    raise ArgumentError,
          "encrypted field key ID must be an integer from 0 through 255"
  end

  defp validate_key_source!(key_id, source) do
    unless Key.valid_source_shape?(source) do
      raise ArgumentError,
            "encrypted field key source for key ID #{key_id} must be :default, a binary key, " <>
              "{:system, name}, a zero-arity function, or an MFA tuple"
    end
  end

  defp validate_runtime_active_key_id!(key_id, keys)
       when is_integer(key_id) and key_id in 0..255 do
    unless Map.has_key?(keys, key_id) do
      raise Error,
        reason: {:unknown_key_id, key_id},
        message:
          "active encrypted field key ID #{key_id} is not configured; add it to the key ring before encrypting data"
    end

    key_id
  end

  defp validate_runtime_active_key_id!(_key_id, _keys) do
    raise Error,
      reason: :invalid_active_key_id,
      message:
        "invalid active key ID; set config :ecto_encrypted, :active_key_id to an integer from 0 through 255"
  end

  defp location_suffix(nil), do: ""
  defp location_suffix(location), do: " for #{location}"
end
