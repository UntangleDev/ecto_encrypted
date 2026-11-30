defmodule Encrypted.Error do
  @moduledoc """
  Raised when an encrypted field cannot be encrypted, loaded, or rotated safely.

  The `reason` field is stable and matchable. The message tells an operator
  what to restore or configure. Neither field contains plaintext, key
  material, or a complete ciphertext. Messages may include a table name,
  storage column name, key ID, environment-variable name, or (during rotation)
  the row primary key.
  """

  defexception [:message, :reason]

  @type reason ::
          :authentication_failed
          | :invalid_active_key_id
          | :invalid_key
          | :invalid_key_ring
          | :invalid_key_source
          | :malformed_envelope
          | :missing_active_key_id
          | :missing_key_ring
          | :rotation_transaction_failed
          | {:environment_variable_missing, binary()}
          | {:invalid_key_context, :table | :field}
          | {:rotation_updated_multiple_rows, pos_integer()}
          | {:unknown_key_id, byte()}
          | {:unknown_version, byte()}

  @type t :: %__MODULE__{message: binary(), reason: reason()}
end
