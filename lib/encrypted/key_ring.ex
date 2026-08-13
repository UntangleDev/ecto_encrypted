defmodule Encrypted.KeyRing do
  @moduledoc false

  alias Encrypted.{Error, Params}

  @spec keys!(Params.t()) :: %{byte() => Encrypted.Key.source()}
  def keys!(%Params{keys: :default}) do
    case Application.fetch_env(:ecto_encrypted, :keys) do
      {:ok, keys} ->
        validate_keys!(keys)

      :error ->
        raise Error,
          reason: :missing_key_ring,
          message:
            "missing key ring; set config :ecto_encrypted, :keys to a map of key IDs to runtime key sources"
    end
  end

  def keys!(%Params{keys: keys}), do: validate_keys!(keys)

  @spec active_key_id!(Params.t(), map()) :: byte()
  def active_key_id!(%Params{active_key_id: :default}, keys) do
    case Application.fetch_env(:ecto_encrypted, :active_key_id) do
      {:ok, key_id} ->
        validate_active_key_id!(key_id, keys)

      :error ->
        raise Error,
          reason: :missing_active_key_id,
          message:
            "missing active key ID; set config :ecto_encrypted, :active_key_id before encrypting data"
    end
  end

  def active_key_id!(%Params{active_key_id: key_id}, keys) do
    validate_active_key_id!(key_id, keys)
  end

  @spec fetch!(map(), term()) :: Encrypted.Key.source()
  def fetch!(keys, key_id) do
    case Map.fetch(keys, key_id) do
      {:ok, source} ->
        source

      :error ->
        raise Error,
          reason: {:unknown_key_id, key_id},
          message:
            "encrypted field envelope references key ID #{key_id}, but that key is not configured; " <>
              "restore key ID #{key_id} before loading this field"
    end
  end

  @spec validate_keys!(term()) :: map()
  def validate_keys!(keys) when is_map(keys) and map_size(keys) > 0 do
    Enum.each(Map.keys(keys), &validate_key_id!/1)
    keys
  end

  def validate_keys!(_keys) do
    raise ArgumentError,
          "encrypted field keys must be a non-empty map of integer IDs from 0 through 255"
  end

  @spec validate_key_id!(term()) :: :ok
  def validate_key_id!(key_id) when is_integer(key_id) and key_id in 0..255, do: :ok

  def validate_key_id!(key_id) do
    raise ArgumentError,
          "encrypted field key ID must be an integer from 0 through 255, got: #{inspect(key_id)}"
  end

  defp validate_active_key_id!(key_id, keys) do
    validate_key_id!(key_id)

    unless Map.has_key?(keys, key_id) do
      raise Error,
        reason: {:unknown_key_id, key_id},
        message:
          "active encrypted field key ID #{key_id} is not configured; add it to the key ring before encrypting data"
    end

    key_id
  end
end
