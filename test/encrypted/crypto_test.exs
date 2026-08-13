defmodule Encrypted.CryptoTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise

  alias Encrypted.{
    Context,
    Crypto,
    Envelope,
    Error,
    Key,
    Params
  }

  @master_key String.duplicate("00", 32)
  @iv Base.decode16!("101112131415161718191a1b", case: :mixed)
  @expected_envelope "0107101112131415161718191a1b1141bae68176d4be3989ff3a87af42c271ae086004c63111b82f7fa1968a47159c"

  test "the complete envelope matches the pinned AES-256-GCM vector" do
    envelope =
      Crypto.encrypt(
        "vector plaintext\0",
        field_key(),
        7,
        @iv,
        aad("users", "email")
      )

    assert Base.encode16(envelope, case: :lower) == @expected_envelope

    assert envelope
           |> Envelope.decode!()
           |> Crypto.decrypt(field_key(), aad("users", "email")) == "vector plaintext\0"
  end

  test "changing any envelope byte makes decryption fail" do
    envelope = Base.decode16!(@expected_envelope, case: :mixed)

    for offset <- 0..(byte_size(envelope) - 1) do
      <<prefix::binary-size(^offset), byte, suffix::binary>> = envelope
      tampered = <<prefix::binary, bxor(byte, 1), suffix::binary>>

      assert_raise Error, fn ->
        tampered
        |> Envelope.decode!()
        |> Crypto.decrypt(field_key(), aad("users", "email"))
      end
    end
  end

  test "the wrong table or field fails authentication" do
    envelope =
      Crypto.encrypt("secret", field_key(), 7, @iv, aad("users", "email"))

    for context <- [aad("admins", "email"), aad("users", "phone")] do
      error =
        assert_raise Error, fn ->
          envelope
          |> Envelope.decode!()
          |> Crypto.decrypt(field_key(), context)
        end

      assert error.reason == :authentication_failed
    end
  end

  test "authentication errors omit plaintext, keys, and complete ciphertexts" do
    plaintext = "message that must stay secret"
    key = field_key()
    envelope = Crypto.encrypt(plaintext, key, 7, @iv, aad("users", "email"))

    error =
      assert_raise Error, fn ->
        envelope
        |> Envelope.decode!()
        |> Crypto.decrypt(key, aad("users", "other_email"))
      end

    refute error.message =~ plaintext
    refute error.message =~ Base.encode16(key, case: :lower)
    refute error.message =~ Base.encode16(envelope, case: :lower)
  end

  test "unknown versions and malformed envelopes have distinct errors" do
    unknown_version =
      assert_raise Error, fn ->
        Envelope.decode!(<<2, 0, 1, 2, 3>>)
      end

    malformed =
      assert_raise Error, fn ->
        Envelope.decode!(<<1, 0, 1, 2, 3>>)
      end

    assert unknown_version.reason == {:unknown_version, 2}
    assert unknown_version.message =~ "deploy code that supports this version"
    assert malformed.reason == :malformed_envelope
    assert malformed.message =~ "trusted backup"
  end

  test "decryption authenticates the version carried by the decoded envelope" do
    version = 2
    context = aad("users", "email")

    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(
        :aes_256_gcm,
        field_key(),
        @iv,
        "older-format plaintext",
        <<version, 7, context::binary>>,
        16,
        true
      )

    envelope = %Envelope{
      version: version,
      key_id: 7,
      iv: @iv,
      tag: tag,
      ciphertext: ciphertext
    }

    assert Crypto.decrypt(envelope, field_key(), context) == "older-format plaintext"
  end

  test "the crypto layer accepts only an already-derived raw field key" do
    hexadecimal_field_key = Base.encode16(field_key(), case: :lower)

    error =
      assert_raise Error, fn ->
        Crypto.encrypt("secret", hexadecimal_field_key, 7, @iv, aad("users", "email"))
      end

    assert error.reason == :invalid_key
    assert error.message == "field key must be exactly 32 raw bytes"
  end

  property "arbitrary binaries round-trip" do
    check all(plaintext <- binary(max_length: 512), max_runs: 100) do
      iv = :crypto.strong_rand_bytes(12)
      envelope = Crypto.encrypt(plaintext, field_key(), 7, iv, aad("users", "email"))

      assert envelope
             |> Envelope.decode!()
             |> Crypto.decrypt(field_key(), aad("users", "email")) == plaintext
    end
  end

  property "arbitrary UTF-8 strings round-trip" do
    check all(plaintext <- string(:utf8, max_length: 128), max_runs: 100) do
      iv = :crypto.strong_rand_bytes(12)
      envelope = Crypto.encrypt(plaintext, field_key(), 7, iv, aad("users", "email"))

      assert envelope
             |> Envelope.decode!()
             |> Crypto.decrypt(field_key(), aad("users", "email")) == plaintext
    end
  end

  property "tampering with a generated envelope always fails" do
    check all(
            plaintext <- binary(max_length: 256),
            offset_seed <- non_negative_integer(),
            max_runs: 50
          ) do
      envelope =
        Crypto.encrypt(
          plaintext,
          field_key(),
          7,
          :crypto.strong_rand_bytes(12),
          aad("users", "email")
        )

      offset = rem(offset_seed, byte_size(envelope))
      <<prefix::binary-size(^offset), byte, suffix::binary>> = envelope
      tampered = <<prefix::binary, bxor(byte, 1), suffix::binary>>

      assert_raise Error, fn ->
        tampered
        |> Envelope.decode!()
        |> Crypto.decrypt(field_key(), aad("users", "email"))
      end
    end
  end

  property "the wrong context always fails" do
    check all(plaintext <- binary(max_length: 256), max_runs: 50) do
      envelope =
        Crypto.encrypt(
          plaintext,
          field_key(),
          7,
          :crypto.strong_rand_bytes(12),
          aad("users", "email")
        )

      error =
        assert_raise Error, fn ->
          envelope
          |> Envelope.decode!()
          |> Crypto.decrypt(field_key(), aad("users", "other_email"))
        end

      assert error.reason == :authentication_failed
    end
  end

  property "the wrong key ID always fails" do
    check all(plaintext <- binary(max_length: 256), max_runs: 50) do
      <<version, _key_id, rest::binary>> =
        Crypto.encrypt(
          plaintext,
          field_key(),
          7,
          :crypto.strong_rand_bytes(12),
          aad("users", "email")
        )

      wrong_key_id = <<version, 8, rest::binary>>

      error =
        assert_raise Error, fn ->
          wrong_key_id
          |> Envelope.decode!()
          |> Crypto.decrypt(field_key(), aad("users", "email"))
        end

      assert error.reason == :authentication_failed
    end
  end

  defp field_key, do: Key.derive!(@master_key, "users", "email")

  defp aad(table, field) do
    %Params{
      schema: __MODULE__,
      field: :unused,
      keys: :default,
      active_key_id: :default,
      key_context: {table, field}
    }
    |> Context.resolve!()
    |> Context.aad()
  end
end
