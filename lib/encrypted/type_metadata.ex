defmodule Encrypted.TypeMetadata do
  @moduledoc false

  alias Encrypted.Params

  @spec params(term()) :: {:ok, Params.t()} | :error
  def params({:parameterized, {Encrypted, %Params{} = params}}), do: {:ok, params}

  def params({:parameterized, Encrypted, %Params{} = params}), do: {:ok, params}

  def params(_type), do: :error
end
