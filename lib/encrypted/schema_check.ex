defmodule Encrypted.SchemaCheck do
  @moduledoc false

  alias Encrypted.TypeMetadata

  # Ecto passes only the inner parameterized type to Encrypted.init/1 when a
  # schema declares {:array, Encrypted} or {:map, Encrypted}. Inspecting the
  # compiled schema through its public __schema__/2 API works across all
  # supported Ecto versions and fails compilation before the module is used.
  @spec __after_compile__(Macro.Env.t(), binary()) :: :ok
  def __after_compile__(%{module: module}, _bytecode) do
    for field <- module.__schema__(:fields) do
      type = module.__schema__(:type, field)

      if composite_encrypted?(type) do
        raise ArgumentError,
              "Encrypted does not support composite field types on #{inspect(module)}.#{field}; " <>
                "store each encrypted value in its own database :binary column"
      end
    end

    :ok
  end

  defp composite_encrypted?({outer, inner}) when outer in [:array, :map],
    do: contains_encrypted?(inner)

  defp composite_encrypted?(_type), do: false

  defp contains_encrypted?({outer, inner}) when outer in [:array, :map],
    do: contains_encrypted?(inner)

  defp contains_encrypted?(type) do
    match?({:ok, _params}, TypeMetadata.params(type))
  end
end
