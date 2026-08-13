defmodule Encrypted.Runtime do
  @moduledoc false

  alias Encrypted.{Context, Crypto, Envelope, Key, KeyRing, Params}

  @iv_bytes 12

  @spec encrypt!(binary(), Params.t()) :: binary()
  def encrypt!(plaintext, %Params{} = params) when is_binary(plaintext) do
    keys = KeyRing.keys!(params)
    key_id = KeyRing.active_key_id!(params, keys)
    context = Context.resolve!(params)

    field_key =
      keys
      |> KeyRing.fetch!(key_id)
      |> Key.resolve!()
      |> then(&Key.derive!(&1, elem(context, 0), elem(context, 1)))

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
    envelope = Envelope.decode!(ciphertext)
    keys = KeyRing.keys!(params)
    context = Context.resolve!(params)

    field_key =
      keys
      |> KeyRing.fetch!(envelope.key_id)
      |> Key.resolve!()
      |> then(&Key.derive!(&1, elem(context, 0), elem(context, 1)))

    Crypto.decrypt(envelope, field_key, Context.aad(context))
  end
end
