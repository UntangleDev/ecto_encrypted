defmodule Encrypted.Envelope do
  @moduledoc false

  alias Encrypted.Error

  @version 1
  @iv_bytes 12
  @tag_bytes 16
  @header_bytes 2 + @iv_bytes + @tag_bytes

  @enforce_keys [:version, :key_id, :iv, :tag, :ciphertext]
  defstruct [:version, :key_id, :iv, :tag, :ciphertext]

  @type t :: %__MODULE__{
          version: byte(),
          key_id: byte(),
          iv: binary(),
          tag: binary(),
          ciphertext: binary()
        }

  @spec version() :: pos_integer()
  def version, do: @version

  @spec encode(t()) :: binary()
  def encode(%__MODULE__{
        version: @version,
        key_id: key_id,
        iv: <<_::binary-size(@iv_bytes)>> = iv,
        tag: <<_::binary-size(@tag_bytes)>> = tag,
        ciphertext: ciphertext
      })
      when key_id in 0..255 and is_binary(ciphertext) do
    <<@version, key_id, iv::binary, tag::binary, ciphertext::binary>>
  end

  @spec decode!(binary(), binary() | nil) :: t()
  def decode!(ciphertext, location \\ nil)

  def decode!(
        <<@version, key_id, iv::binary-size(@iv_bytes), tag::binary-size(@tag_bytes),
          ciphertext::binary>>,
        _location
      ) do
    %__MODULE__{
      version: @version,
      key_id: key_id,
      iv: iv,
      tag: tag,
      ciphertext: ciphertext
    }
  end

  def decode!(<<version, _rest::binary>>, location) when version != @version do
    raise Error,
      reason: {:unknown_version, version},
      message:
        "encrypted field envelope#{location_suffix(location)} uses unsupported version #{version}; " <>
          "deploy code that supports this version or restore a compatible ciphertext"
  end

  def decode!(ciphertext, location)
      when is_binary(ciphertext) and byte_size(ciphertext) < @header_bytes do
    raise Error,
      reason: :malformed_envelope,
      message:
        "encrypted field envelope#{location_suffix(location)} is malformed; " <>
          "restore the original ciphertext from a trusted backup"
  end

  defp location_suffix(nil), do: ""
  defp location_suffix(location), do: " for #{location}"
end
