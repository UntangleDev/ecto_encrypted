defmodule Encrypted.Context do
  @moduledoc false

  alias Encrypted.{Packing, Params}

  @aad_domain "ecto_encrypted/aad/v1"

  @spec resolve!(Params.t()) :: {binary(), binary()}
  def resolve!(%Params{key_context: {table, field}})
      when is_binary(table) and table != "" and is_binary(field) and field != "" do
    {table, field}
  end

  def resolve!(%Params{key_context: {table, field}}) do
    normalize!(table, field)
  end

  def resolve!(%Params{key_context: nil, schema: schema, field: field}) do
    table = schema.__schema__(:source)
    storage_field = schema.__schema__(:field_source, field)
    normalize!(table, storage_field)
  end

  @spec format_location({binary(), binary()}) :: binary()
  def format_location({table, field}), do: "#{table}.#{field}"

  @spec aad({binary(), binary()}) :: binary()
  def aad({table, field}) do
    Packing.pack([@aad_domain, table, field])
  end

  defp normalize!(table, field) do
    {
      Packing.context_part!(table, :table),
      Packing.context_part!(field, :field)
    }
  end
end
