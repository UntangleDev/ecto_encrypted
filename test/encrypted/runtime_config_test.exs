defmodule Encrypted.RuntimeConfigTest do
  use ExUnit.Case, async: false

  alias Encrypted.{DefaultConfigRecord, Error, Key, KeyRing, Params, TestKeys}

  setup do
    original_keys = Application.fetch_env(:ecto_encrypted, :keys)
    original_active_key_id = Application.fetch_env(:ecto_encrypted, :active_key_id)
    original_master_key = Application.fetch_env(:ecto_encrypted, :master_key)

    on_exit(fn ->
      restore_env(:keys, original_keys)
      restore_env(:active_key_id, original_active_key_id)
      restore_env(:master_key, original_master_key)
    end)

    :ok
  end

  test "master_key: :default raises invalid_key_source instead of looping forever" do
    Application.put_env(:ecto_encrypted, :master_key, :default)

    error =
      assert_raise Error, fn ->
        Key.resolve!(:default)
      end

    assert error.reason == :invalid_key_source
    assert error.message =~ "cannot be :default"
  end

  test "missing and invalid runtime key rings raise Encrypted.Error without echoing contents" do
    type = DefaultConfigRecord.__schema__(:type, :secret)

    Application.delete_env(:ecto_encrypted, :keys)

    missing =
      assert_raise Error, fn ->
        Ecto.Type.dump(type, "secret")
      end

    assert missing.reason == :missing_key_ring

    secret_map_value = "must-not-echo-ring-secret"
    Application.put_env(:ecto_encrypted, :keys, %{})

    empty =
      assert_raise Error, fn ->
        Ecto.Type.dump(type, "secret")
      end

    assert empty.reason == :invalid_key_ring

    Application.put_env(:ecto_encrypted, :keys, secret_map_value)

    non_map =
      assert_raise Error, fn ->
        Ecto.Type.dump(type, "secret")
      end

    assert non_map.reason == :invalid_key_ring
    refute non_map.message =~ secret_map_value
  end

  test "missing and invalid runtime active_key_id raise Encrypted.Error without echoing values" do
    type = DefaultConfigRecord.__schema__(:type, :secret)

    Application.delete_env(:ecto_encrypted, :active_key_id)

    missing =
      assert_raise Error, fn ->
        Ecto.Type.dump(type, "secret")
      end

    assert missing.reason == :missing_active_key_id

    secret_mistaken_as_id = "super-secret-accidentally-placed-here"
    Application.put_env(:ecto_encrypted, :active_key_id, secret_mistaken_as_id)

    invalid =
      assert_raise Error, fn ->
        Ecto.Type.dump(type, "secret")
      end

    assert invalid.reason == :invalid_active_key_id
    refute invalid.message =~ secret_mistaken_as_id
  end

  test "unrelated invalid entries do not block normal runtime dump/load but fail rotation ring validation" do
    type = DefaultConfigRecord.__schema__(:type, :secret)

    Application.put_env(:ecto_encrypted, :keys, %{
      2 => {TestKeys, :key_two, []},
      99 => {:env, "TYPO_SOURCE"}
    })

    Application.put_env(:ecto_encrypted, :active_key_id, 2)

    assert {:ok, ciphertext} = Ecto.Type.dump(type, "still works")
    assert Ecto.Type.load(type, ciphertext) == {:ok, "still works"}

    params = %Params{
      schema: DefaultConfigRecord,
      field: :secret,
      keys: :default,
      active_key_id: :default,
      key_context: nil
    }

    error =
      assert_raise Error, fn ->
        KeyRing.all_keys!(params)
      end

    assert error.reason == :invalid_key_source
    assert error.message =~ "key ID 99"
  end

  defp restore_env(key, {:ok, value}), do: Application.put_env(:ecto_encrypted, key, value)
  defp restore_env(key, :error), do: Application.delete_env(:ecto_encrypted, key)
end
