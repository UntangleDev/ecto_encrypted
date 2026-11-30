defmodule Encrypted.KeyTest do
  use ExUnit.Case, async: true

  alias Encrypted.{Error, Key}

  @master_key String.duplicate("00", 32)
  @expected_field_key "71edfd3a21c5850a0a0f6d95afc6432901bad2c04520e56c4ba2b99c709aa035"
  @blind_index_key "7312e67bce41e9571f100c575666acdcbbdb7aec6ad16661890544f234a9b9bd"

  test "derivation matches the pinned regression vector" do
    key = Encrypted.derive_key(@master_key, "users", "email")

    assert Base.encode16(key, case: :lower) == @expected_field_key
  end

  test "raw and hexadecimal master keys derive the same field key" do
    raw_master_key = Base.decode16!(@master_key, case: :mixed)

    assert Encrypted.derive_key(raw_master_key, "users", "email") ==
             Encrypted.derive_key(@master_key, "users", "email")
  end

  test "table and field produce separate keys" do
    key = Encrypted.derive_key(@master_key, "users", "email")

    refute key == Encrypted.derive_key(@master_key, "admins", "email")
    refute key == Encrypted.derive_key(@master_key, "users", "phone")
  end

  test "the encryption and blind-index domains produce different keys" do
    encryption_key =
      @master_key
      |> Encrypted.derive_key("users", "email")
      |> Base.encode16(case: :lower)

    refute encryption_key == @blind_index_key
  end

  test "generated keys are random lowercase hexadecimal values" do
    first = Encrypted.generate_key()
    second = Encrypted.generate_key()

    assert first =~ ~r/\A[0-9a-f]{64}\z/
    assert second =~ ~r/\A[0-9a-f]{64}\z/
    refute first == second
  end

  test "resolves environment, function, and MFA sources" do
    variable = "ECTO_ENCRYPTED_TEST_KEY_#{System.unique_integer([:positive])}"
    System.put_env(variable, @master_key)
    on_exit(fn -> System.delete_env(variable) end)

    expected = Base.decode16!(@master_key, case: :mixed)

    assert Key.resolve!({:system, variable}) == expected
    assert Key.resolve!(fn -> @master_key end) == expected
    assert Key.resolve!({__MODULE__, :test_key, []}) == expected
  end

  test "errors do not echo malformed key material" do
    secret = "this key material must never appear in an error"

    error =
      assert_raise Error, fn ->
        Key.resolve!(secret)
      end

    assert error.reason == :invalid_key
    refute error.message =~ secret
  end

  test "missing environment variables produce a matchable error" do
    variable = "ECTO_ENCRYPTED_MISSING_#{System.unique_integer([:positive])}"

    error =
      assert_raise Error, fn ->
        Key.resolve!({:system, variable})
      end

    assert error.reason == {:environment_variable_missing, variable}
    assert error.message =~ "restore it before using the field"
  end

  test "empty context parts are rejected" do
    error =
      assert_raise Error, fn ->
        Encrypted.derive_key(@master_key, "", "email")
      end

    assert error.reason == {:invalid_key_context, :table}
  end

  test "empty system environment variable names are rejected" do
    error =
      assert_raise Error, fn ->
        Key.resolve!({:system, ""})
      end

    assert error.reason == :invalid_key_source
  end

  test "validates key source shapes without resolving them" do
    assert Key.valid_source_shape?("unused")
    assert Key.valid_source_shape?({:system, "MY_KEY"})
    assert Key.valid_source_shape?({__MODULE__, :test_key, []})
    assert Key.valid_source_shape?(fn -> @master_key end)

    refute Key.valid_source_shape?(:default)
    refute Key.valid_source_shape?({:env, "MY_KEY"})
    refute Key.valid_source_shape?({:system, ""})
    refute Key.valid_source_shape?({:system, :MY_KEY})
    refute Key.valid_source_shape?(fn _arg -> @master_key end)
    refute Key.valid_source_shape?(123)
  end

  test "rejects :default as a key source" do
    error =
      assert_raise Error, fn ->
        Key.resolve!(:default)
      end

    assert error.reason == :invalid_key_source
  end

  def test_key, do: @master_key
end
