defmodule Encrypted.Params do
  @moduledoc false

  @enforce_keys [:schema, :field, :keys, :active_key_id, :key_context]
  defstruct [:schema, :field, :keys, :active_key_id, :key_context]

  @type t :: %__MODULE__{
          schema: module(),
          field: atom(),
          keys: :default | %{optional(byte()) => Encrypted.Key.source()},
          active_key_id: :default | byte(),
          key_context: nil | {String.Chars.t(), String.Chars.t()}
        }
end
