defmodule Encrypted.Crypto do
  @moduledoc false

  alias Encrypted.{Envelope, Error, Key}

  @iv_bytes 12
  @tag_bytes 16

  @spec encrypt(binary(), binary(), byte(), binary(), binary()) :: binary()
  def encrypt(plaintext, key, key_id, iv, aad)
      when is_binary(plaintext) and is_integer(key_id) and key_id in 0..255 and
             is_binary(iv) and byte_size(iv) == @iv_bytes and is_binary(aad) do
    key = Key.raw!(key, "field key")
    version = Envelope.version()

    authenticated_data = authenticated_data(version, key_id, aad)

    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(
        :aes_256_gcm,
        key,
        iv,
        plaintext,
        authenticated_data,
        @tag_bytes,
        true
      )

    Envelope.encode(%Envelope{
      version: version,
      key_id: key_id,
      iv: iv,
      tag: tag,
      ciphertext: ciphertext
    })
  end

  @spec decrypt(Envelope.t(), binary(), binary(), binary() | nil) :: binary()
  def decrypt(%Envelope{} = envelope, key, aad, location \\ nil) when is_binary(aad) do
    key = Key.raw!(key, "field key")
    authenticated_data = authenticated_data(envelope.version, envelope.key_id, aad)

    case :crypto.crypto_one_time_aead(
           :aes_256_gcm,
           key,
           envelope.iv,
           envelope.ciphertext,
           authenticated_data,
           envelope.tag,
           false
         ) do
      plaintext when is_binary(plaintext) ->
        plaintext

      :error ->
        raise Error,
          reason: :authentication_failed,
          message:
            "encrypted field authentication failed#{location_suffix(location)}; " <>
              "restore the original ciphertext and verify the key context and key material"
    end
  end

  # The context packing remains a self-contained AAD value. Prepending the
  # envelope's own version and key ID authenticates the cleartext header. Using
  # the decoded version here also preserves old-version reads after a future
  # implementation changes the current write version.
  defp authenticated_data(version, key_id, context_aad) do
    IO.iodata_to_binary([<<version, key_id>>, context_aad])
  end

  defp location_suffix(nil), do: ""
  defp location_suffix(location), do: " for #{location}"
end
