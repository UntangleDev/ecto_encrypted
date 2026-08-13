defmodule Encrypted.Packing do
  @moduledoc false

  alias Encrypted.Error

  @spec context_part!(term(), :table | :field) :: binary()
  def context_part!(value, part) when part in [:table, :field] do
    if String.Chars.impl_for(value) do
      value = to_string(value)

      if value == "" do
        raise Error,
          reason: {:invalid_key_context, part},
          message: "encrypted field key context #{part} cannot be empty"
      end

      value
    else
      raise Error,
        reason: {:invalid_key_context, part},
        message: "encrypted field key context #{part} must implement String.Chars"
    end
  end

  @spec pack([binary()]) :: binary()
  def pack(parts) when is_list(parts) do
    encoded_parts =
      Enum.map(parts, fn part ->
        <<byte_size(part)::unsigned-little-integer-size(64), part::binary>>
      end)

    IO.iodata_to_binary([<<length(parts)::unsigned-little-integer-size(32)>> | encoded_parts])
  end
end
