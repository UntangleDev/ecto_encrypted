defmodule Encrypted.Rotate.Result do
  @moduledoc """
  Counts returned by `Encrypted.Rotate.run/4` and passed to `:on_batch`.

  Each field counts non-nil rows examined during the run or batch:

    * `:updated` — rows re-encrypted and written with the active key.
    * `:skipped` — rows read with an old key whose optimistic update affected
      zero rows because another writer changed the stored bytes first.
    * `:already_active` — rows already encrypted with the active key.

  Confirm that both `updated == 0` and `skipped == 0` on a verification scan
  before removing an old key from configuration.
  """

  @enforce_keys [:updated, :skipped, :already_active]
  defstruct [:updated, :skipped, :already_active]

  @type t :: %__MODULE__{
          updated: non_neg_integer(),
          skipped: non_neg_integer(),
          already_active: non_neg_integer()
        }
end
