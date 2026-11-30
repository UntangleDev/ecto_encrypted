defmodule Encrypted.Runtime do
  @moduledoc false

  alias Encrypted.{Context, Crypto, Envelope, Key, KeyRing, Params}

  @iv_bytes 12

  @spec encrypt!(binary(), Params.t()) :: binary()
  def encrypt!(plaintext, %Params{} = params) when is_binary(plaintext) do
    context = Context.resolve!(params)
    location = Context.format_location(context)
    keys = KeyRing.keys!(params)
    key_id = KeyRing.active_key_id!(params, keys)

    field_key =
      keys
      |> KeyRing.fetch!(key_id, location)
      |> Key.resolve!()
      |> Key.derive_normalized!(context)

    Crypto.encrypt(
      plaintext,
      field_key,
      key_id,
      :crypto.strong_rand_bytes(@iv_bytes),
      Context.aad(context)
    )
  end

  @spec decrypt!(binary(), Params.t()) :: binary()
  def decrypt!(ciphertext, %Params{} = params) when is_binary(ciphertext) do
    context = Context.resolve!(params)
    location = Context.format_location(context)
    envelope = Envelope.decode!(ciphertext, location)
    keys = KeyRing.keys!(params)

    field_key =
      keys
      |> KeyRing.fetch!(envelope.key_id, location)
      |> Key.resolve!()
      |> Key.derive_normalized!(context)

    Crypto.decrypt(envelope, field_key, Context.aad(context), location)
  end
end
