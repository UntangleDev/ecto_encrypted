defmodule Encrypted.TypeTest do
  use ExUnit.Case, async: true

  doctest Encrypted

  alias Encrypted.{
    ContextPreservingRecord,
    CustomSourceRecord,
    DefaultConfigRecord,
    EmbeddedTestRecord,
    Error,
    ExplicitlyUnredactedRecord,
    OtherColumnRecord,
    OtherTableRecord,
    Params,
    TestRecordV1,
    TestRecordV2,
    TypeMetadata
  }

  test "casts binary plaintext and passes nil through storage callbacks" do
    type = field_type(TestRecordV2, :secret)

    assert Ecto.Type.cast(type, "plaintext") == {:ok, "plaintext"}
    assert Ecto.Type.cast(type, <<0, 255>>) == {:ok, <<0, 255>>}
    assert Ecto.Type.cast(type, nil) == {:ok, nil}
    assert Ecto.Type.cast(type, 123) == :error
    assert Ecto.Type.dump(type, nil) == {:ok, nil}
    assert Ecto.Type.load(type, nil) == {:ok, nil}
  end

  test "rejects embedded serialization with a direct error" do
    type = field_type(TestRecordV2, :secret)
    message = ~r/does not support embedded schemas or Ecto\.Type\.embedded_dump/

    assert_raise ArgumentError, message, fn ->
      Ecto.Type.embed_as(type, :json)
    end

    assert_raise ArgumentError, message, fn ->
      Ecto.Type.embedded_dump(type, "secret", :json)
    end
  end

  test "rejects encrypted fields in embedded schemas while compiling the schema" do
    module = Module.concat(__MODULE__, "Embedded#{System.unique_integer([:positive])}")

    source = """
    defmodule #{inspect(module)} do
      use Ecto.Schema

      embedded_schema do
        field :secret, Encrypted, redact: true
      end
    end
    """

    assert_raise ArgumentError, ~r/does not support fields in embedded schemas/, fn ->
      Code.compile_string(source)
    end
  end

  test "recognizes the parameterized metadata shapes used by Ecto 3.11 and later releases" do
    assert {:ok, %Params{} = params} =
             TestRecordV2
             |> field_type(:secret)
             |> TypeMetadata.params()

    assert TypeMetadata.params({:parameterized, Encrypted, params}) == {:ok, params}
    assert TypeMetadata.params(:binary) == :error
  end

  test "dump is non-deterministic and load restores plaintext" do
    type = field_type(TestRecordV2, :secret)

    assert {:ok, first} = Ecto.Type.dump(type, "same plaintext")
    assert {:ok, second} = Ecto.Type.dump(type, "same plaintext")

    refute first == second
    refute first =~ "same plaintext"
    assert <<1, 2, _rest::binary>> = first
    assert Ecto.Type.load(type, first) == {:ok, "same plaintext"}
    assert Ecto.Type.load(type, second) == {:ok, "same plaintext"}
  end

  test "old configured keys remain readable after the active key changes" do
    old_type = field_type(TestRecordV1, :secret)
    new_type = field_type(TestRecordV2, :secret)

    assert {:ok, old_ciphertext} = Ecto.Type.dump(old_type, "old value")
    assert <<1, 1, _rest::binary>> = old_ciphertext
    assert Ecto.Type.load(new_type, old_ciphertext) == {:ok, "old value"}
  end

  test "unknown key IDs fail with an actionable typed error" do
    type = field_type(TestRecordV1, :secret)
    assert {:ok, <<version, _old_id, rest::binary>>} = Ecto.Type.dump(type, "secret")

    error =
      assert_raise Error, fn ->
        Ecto.Type.load(type, <<version, 99, rest::binary>>)
      end

    assert error.reason == {:unknown_key_id, 99}
    assert error.message =~ "restore key ID 99"
    refute error.message =~ Base.encode16(rest)
  end

  test "ciphertexts cannot move to another table or column" do
    source_type = field_type(TestRecordV1, :secret)
    assert {:ok, ciphertext} = Ecto.Type.dump(source_type, "bound value")

    for target_type <- [
          field_type(OtherTableRecord, :secret),
          field_type(OtherColumnRecord, :other_secret)
        ] do
      error =
        assert_raise Error, fn ->
          Ecto.Type.load(target_type, ciphertext)
        end

      assert error.reason == :authentication_failed
    end
  end

  test "a key_context override preserves the original table and column context" do
    source_type = field_type(TestRecordV1, :secret)
    renamed_type = field_type(ContextPreservingRecord, :renamed_secret)

    assert {:ok, ciphertext} = Ecto.Type.dump(source_type, "survives rename")
    assert Ecto.Type.load(renamed_type, ciphertext) == {:ok, "survives rename"}
  end

  test "a custom storage source binds ciphertext to the physical column name" do
    source_type = field_type(TestRecordV1, :secret)
    aliased_type = field_type(CustomSourceRecord, :email)

    assert {:ok, ciphertext} = Ecto.Type.dump(source_type, "bound by storage column")
    assert Ecto.Type.load(aliased_type, ciphertext) == {:ok, "bound by storage column"}
  end

  test "load errors include table and column context without exposing secrets" do
    type = field_type(TestRecordV1, :secret)
    other_type = field_type(OtherTableRecord, :secret)
    assert {:ok, ciphertext} = Ecto.Type.dump(type, "sensitive plaintext")

    auth_error =
      assert_raise Error, fn ->
        Ecto.Type.load(other_type, ciphertext)
      end

    assert auth_error.reason == :authentication_failed
    assert auth_error.message =~ "other_encrypted_records.secret"
    refute auth_error.message =~ "sensitive plaintext"

    malformed_error =
      assert_raise Error, fn ->
        Ecto.Type.load(type, <<1, 1, 2, 3>>)
      end

    assert malformed_error.reason == :malformed_envelope
    assert malformed_error.message =~ "ecto_encrypted_records.secret"

    version_error =
      assert_raise Error, fn ->
        Ecto.Type.load(type, <<9, 1, 2, 3>>)
      end

    assert version_error.reason == {:unknown_version, 9}
    assert version_error.message =~ "ecto_encrypted_records.secret"

    <<version, _id, rest::binary>> = ciphertext

    unknown_key_error =
      assert_raise Error, fn ->
        Ecto.Type.load(type, <<version, 42, rest::binary>>)
      end

    assert unknown_key_error.reason == {:unknown_key_id, 42}
    assert unknown_key_error.message =~ "ecto_encrypted_records.secret"
  end

  test "default field options resolve the application key ring at runtime" do
    type = field_type(DefaultConfigRecord, :secret)

    assert {:ok, ciphertext} = Ecto.Type.dump(type, "configured")
    assert <<1, 2, _rest::binary>> = ciphertext
    assert Ecto.Type.load(type, ciphertext) == {:ok, "configured"}
  end

  test "redacted schema fields do not expose plaintext through Inspect" do
    inspected = inspect(%TestRecordV2{secret: "must not appear"})

    assert TestRecordV2.__schema__(:redact_fields) == [:secret]
    refute inspected =~ "must not appear"
  end

  test "rejects a field that makes no explicit redaction decision" do
    module = Module.concat(__MODULE__, "Unredacted#{System.unique_integer([:positive])}")

    source = """
    defmodule #{inspect(module)} do
      use Ecto.Schema

      schema "unredacted_records" do
        field :secret, Encrypted,
          keys: %{1 => String.duplicate("00", 32)},
          active_key_id: 1
      end
    end
    """

    assert_raise ArgumentError, ~r/must set redact: true or redact: false/, fn ->
      Code.compile_string(source)
    end
  end

  test "accepts explicit redaction and explicit plaintext inspection" do
    assert TestRecordV2.__schema__(:redact_fields) == [:secret]
    assert ExplicitlyUnredactedRecord.__schema__(:redact_fields) == []

    assert inspect(%ExplicitlyUnredactedRecord{secret: "allowed plaintext"}) =~
             "allowed plaintext"
  end

  test "a schema-wide policy does not replace the field decision" do
    module = Module.concat(__MODULE__, "SchemaRedaction#{System.unique_integer([:positive])}")

    source = """
    defmodule #{inspect(module)} do
      use Ecto.Schema

      @schema_redact :all_except_primary_keys
      schema "schema_redaction_records" do
        field :secret, Encrypted,
          keys: %{1 => String.duplicate("00", 32)},
          active_key_id: 1
      end
    end
    """

    assert_raise ArgumentError, ~r/must set redact: true or redact: false/, fn ->
      Code.compile_string(source)
    end
  end

  test "rejects non-nil default values while compiling the schema and allows default: nil" do
    module = Module.concat(__MODULE__, "NonNilDefault#{System.unique_integer([:positive])}")

    source = """
    defmodule #{inspect(module)} do
      use Ecto.Schema

      schema "non_nil_default_records" do
        field :secret, Encrypted,
          keys: %{1 => String.duplicate("00", 32)},
          active_key_id: 1,
          default: "",
          redact: true
      end
    end
    """

    assert_raise ArgumentError, ~r/does not support a non-nil :default/, fn ->
      Code.compile_string(source)
    end

    nil_module = Module.concat(__MODULE__, "NilDefault#{System.unique_integer([:positive])}")

    nil_source = """
    defmodule #{inspect(nil_module)} do
      use Ecto.Schema

      @derive_inspect_for_redacted_fields false
      schema "nil_default_records" do
        field :secret, Encrypted,
          keys: %{1 => String.duplicate("00", 32)},
          active_key_id: 1,
          default: nil,
          redact: true
      end
    end
    """

    assert [{^nil_module, _bytecode}] = Code.compile_string(nil_source)
  end

  test "rejects primary_key: true, virtual: true, and composite types while compiling the schema" do
    pk_module = Module.concat(__MODULE__, "PrimaryKey#{System.unique_integer([:positive])}")

    pk_source = """
    defmodule #{inspect(pk_module)} do
      use Ecto.Schema

      @primary_key false
      schema "pk_encrypted_records" do
        field :id, Encrypted, primary_key: true, redact: true
      end
    end
    """

    assert_raise ArgumentError, ~r/does not support primary_key: true/, fn ->
      Code.compile_string(pk_source)
    end

    virtual_module = Module.concat(__MODULE__, "Virtual#{System.unique_integer([:positive])}")

    virtual_source = """
    defmodule #{inspect(virtual_module)} do
      use Ecto.Schema

      schema "virtual_encrypted_records" do
        field :secret, Encrypted, virtual: true, redact: true
      end
    end
    """

    assert_raise ArgumentError, ~r/does not support virtual: true/, fn ->
      Code.compile_string(virtual_source)
    end

    for {suffix, type_expr} <- [
          {"Array", "{:array, Encrypted}"},
          {"Map", "{:map, Encrypted}"},
          {"Nested", "{:array, {:map, Encrypted}}"}
        ] do
      composite_module =
        Module.concat(__MODULE__, "Composite#{suffix}#{System.unique_integer([:positive])}")

      composite_source = """
      defmodule #{inspect(composite_module)} do
        use Ecto.Schema

        @derive_inspect_for_redacted_fields false
        schema "composite_encrypted_records" do
          field :secret, #{type_expr}, redact: true
        end
      end
      """

      assert_raise ArgumentError, ~r/does not support composite field types/, fn ->
        Code.compile_string(composite_source)
      end
    end
  end

  test "init rejects unknown and inconsistent options" do
    base = [schema: TestRecordV2, field: :secret, redact: true]

    assert_raise ArgumentError, "unknown encrypted field options: [:active_key]", fn ->
      Encrypted.init(base ++ [active_key: 1])
    end

    assert_raise ArgumentError, ~r/key ID must be an integer from 0 through 255/, fn ->
      Encrypted.init(base ++ [keys: %{256 => "unused"}, active_key_id: 256])
    end

    assert_raise ArgumentError, ~r/active_key_id 2 is absent/, fn ->
      Encrypted.init(base ++ [keys: %{1 => "unused"}, active_key_id: 2])
    end

    assert_raise ArgumentError, ~r/declares :keys without :active_key_id/, fn ->
      Encrypted.init(base ++ [keys: %{1 => "unused"}])
    end

    assert_raise ArgumentError, ~r/declares :active_key_id without :keys/, fn ->
      Encrypted.init(base ++ [active_key_id: 1])
    end

    assert_raise ArgumentError, ~r/keys must be a non-empty map/, fn ->
      Encrypted.init(base ++ [keys: :default, active_key_id: :default])
    end

    assert_raise ArgumentError, ~r/key ID must be an integer from 0 through 255/, fn ->
      Encrypted.init(base ++ [keys: %{1 => "unused"}, active_key_id: :default])
    end

    assert_raise ArgumentError, ~r/key source for key ID 1/, fn ->
      Encrypted.init(base ++ [keys: %{1 => :default}, active_key_id: 1])
    end

    assert_raise ArgumentError, ~r/key source for key ID 1/, fn ->
      Encrypted.init(base ++ [keys: %{1 => {:env, "MY_KEY"}}, active_key_id: 1])
    end

    assert_raise ArgumentError, ~r/key source for key ID 1/, fn ->
      Encrypted.init(base ++ [keys: %{1 => {:system, ""}}, active_key_id: 1])
    end

    assert_raise ArgumentError, ~r/key_context must be a \{table, field\} tuple/, fn ->
      Encrypted.init(base ++ [key_context: "users.secret"])
    end

    assert_raise ArgumentError, ~r/key_context table cannot be empty/, fn ->
      Encrypted.init(base ++ [key_context: {"", "secret"}])
    end

    assert_raise ArgumentError, ~r/key_context field must implement String\.Chars/, fn ->
      Encrypted.init(base ++ [key_context: {"users", %{}}])
    end

    assert_raise ArgumentError, ~r/redact must be true or false/, fn ->
      Encrypted.init(Keyword.put(base, :redact, :sometimes))
    end

    assert_raise ArgumentError, ~r/does not support fields in embedded schemas/, fn ->
      Encrypted.init(schema: EmbeddedTestRecord, field: :name, redact: true)
    end
  end

  defp field_type(schema, field), do: schema.__schema__(:type, field)
end
