defmodule Encrypted.RotateTest do
  use ExUnit.Case, async: false

  import Ecto.Query

  alias Ecto.Adapters.SQL

  alias Encrypted.{
    Error,
    NoPrimaryKeyRecord,
    PlainRecord,
    PrefixedRecordV1,
    PrefixedRecordV2,
    Rotate,
    TestRecordV1,
    TestRecordV2,
    TestRecordV2Only,
    TestRepo
  }

  alias Encrypted.Rotate.Result

  @moduletag :integration

  setup_all do
    SQL.query!(
      TestRepo,
      """
      CREATE TABLE IF NOT EXISTS ecto_encrypted_records (
        id bigserial PRIMARY KEY,
        secret bytea,
        category text
      )
      """
    )

    on_exit(fn ->
      SQL.query!(TestRepo, "DROP TABLE IF EXISTS ecto_encrypted_records")
    end)

    :ok
  end

  setup do
    TestRepo.delete_all(TestRecordV2)
    :ok
  end

  test "PostgreSQL stores ciphertext and the type loads plaintext" do
    record = TestRepo.insert!(%TestRecordV2{secret: "database secret", category: "test"})

    %{rows: [[stored]]} =
      SQL.query!(
        TestRepo,
        "SELECT secret FROM ecto_encrypted_records WHERE id = $1",
        [record.id]
      )

    assert <<1, 2, _rest::binary>> = stored
    refute stored =~ "database secret"
    assert TestRepo.get!(TestRecordV2, record.id).secret == "database secret"
  end

  test "same-column ciphertext remains valid when moved to another row" do
    source = TestRepo.insert!(%TestRecordV2{secret: "source value"})
    target = TestRepo.insert!(%TestRecordV2{secret: "target value"})

    SQL.query!(
      TestRepo,
      """
      UPDATE ecto_encrypted_records
      SET secret = (
        SELECT secret FROM ecto_encrypted_records WHERE id = $1
      )
      WHERE id = $2
      """,
      [source.id, target.id]
    )

    assert TestRepo.get!(TestRecordV2, target.id).secret == "source value"
  end

  test "rotates old rows in bounded batches and permits removal of the old key" do
    records =
      for number <- 1..5 do
        TestRepo.insert!(%TestRecordV1{
          secret: "old secret #{number}",
          category: if(rem(number, 2) == 0, do: "even", else: "odd")
        })
      end

    assert Enum.map(TestRepo.all(TestRecordV2), & &1.secret) |> Enum.sort() ==
             Enum.map(records, & &1.secret) |> Enum.sort()

    assert Rotate.run(TestRepo, TestRecordV2, :secret, batch_size: 2) ==
             %Result{updated: 5, skipped: 0, already_active: 0}

    assert Rotate.run(TestRepo, TestRecordV2, :secret, batch_size: 2) ==
             %Result{updated: 0, skipped: 0, already_active: 5}

    assert Enum.map(TestRepo.all(TestRecordV2Only), & &1.secret) |> Enum.sort() ==
             Enum.map(records, & &1.secret) |> Enum.sort()

    %{rows: rows} =
      SQL.query!(
        TestRepo,
        "SELECT get_byte(secret, 1) FROM ecto_encrypted_records ORDER BY id"
      )

    assert Enum.all?(rows, fn [key_id] -> key_id == 2 end)
  end

  test "accepts a scoped where query" do
    first = TestRepo.insert!(%TestRecordV1{secret: "first", category: "selected"})
    second = TestRepo.insert!(%TestRecordV1{secret: "second", category: "ignored"})

    query = from(record in TestRecordV2, where: record.category == "selected")

    assert Rotate.run(TestRepo, TestRecordV2, :secret, query: query) ==
             %Result{updated: 1, skipped: 0, already_active: 0}

    assert key_id(first.id) == 2
    assert key_id(second.id) == 1
  end

  test "rejects query shapes beyond plain where clauses" do
    unsupported_queries = [
      from(record in TestRecordV2, distinct: true),
      from(record in TestRecordV2, group_by: record.category),
      from(record in TestRecordV2,
        join: other in TestRecordV2,
        on: other.id == record.id
      ),
      from(record in TestRecordV2, order_by: record.id, limit: 1)
    ]

    Enum.each(unsupported_queries, fn query ->
      assert_raise ArgumentError, ~r/may only contain where clauses/, fn ->
        Rotate.run(TestRepo, TestRecordV2, :secret, query: query)
      end
    end)
  end

  test "leaves nil rows untouched across multiple batches" do
    first = TestRepo.insert!(%TestRecordV1{secret: "first", category: "a"})
    empty = TestRepo.insert!(%TestRecordV1{secret: nil, category: "b"})
    last = TestRepo.insert!(%TestRecordV1{secret: "last", category: "c"})

    assert Rotate.run(TestRepo, TestRecordV2, :secret, batch_size: 1) ==
             %Result{updated: 2, skipped: 0, already_active: 0}

    assert Rotate.run(TestRepo, TestRecordV2, :secret, batch_size: 1) ==
             %Result{updated: 0, skipped: 0, already_active: 2}

    assert key_id(first.id) == 2
    assert TestRepo.get!(TestRecordV2, empty.id).secret == nil
    assert key_id(last.id) == 2
  end

  test "rotates the overridden PostgreSQL schema prefix instead of @schema_prefix" do
    for schema_name <- ["ecto_encrypted_tenant_a", "ecto_encrypted_tenant_b"] do
      SQL.query!(TestRepo, "CREATE SCHEMA IF NOT EXISTS #{schema_name}")

      SQL.query!(
        TestRepo,
        """
        CREATE TABLE IF NOT EXISTS #{schema_name}.ecto_encrypted_records (
          id bigserial PRIMARY KEY,
          secret bytea,
          category text
        )
        """
      )
    end

    on_exit(fn ->
      SQL.query!(TestRepo, "DROP SCHEMA IF EXISTS ecto_encrypted_tenant_a CASCADE")
      SQL.query!(TestRepo, "DROP SCHEMA IF EXISTS ecto_encrypted_tenant_b CASCADE")
    end)

    tenant_a = TestRepo.insert!(%PrefixedRecordV1{secret: "tenant a secret"})

    tenant_b =
      TestRepo.insert!(
        %PrefixedRecordV1{secret: "tenant b secret"},
        prefix: "ecto_encrypted_tenant_b"
      )

    override_query = from(record in PrefixedRecordV2, prefix: "ecto_encrypted_tenant_b")

    assert Rotate.run(TestRepo, PrefixedRecordV2, :secret, query: override_query) ==
             %Result{updated: 1, skipped: 0, already_active: 0}

    assert Rotate.run(TestRepo, PrefixedRecordV2, :secret, query: override_query) ==
             %Result{updated: 0, skipped: 0, already_active: 1}

    assert key_id_in_schema("ecto_encrypted_tenant_a", tenant_a.id) == 1
    assert key_id_in_schema("ecto_encrypted_tenant_b", tenant_b.id) == 2

    assert TestRepo.one!(
             from(record in PrefixedRecordV2,
               prefix: "ecto_encrypted_tenant_b",
               where: record.id == ^tenant_b.id
             )
           ).secret == "tenant b secret"
  end

  test "raises an actionable error with table, column, and primary key when a row is damaged" do
    record = TestRepo.insert!(%TestRecordV1{secret: "valid before corruption"})

    SQL.query!(
      TestRepo,
      "UPDATE ecto_encrypted_records SET secret = $1 WHERE id = $2",
      [<<1, 1, 0::96, 0::128, "tampered">>, record.id]
    )

    error =
      assert_raise Error, fn ->
        Rotate.run(TestRepo, TestRecordV2, :secret)
      end

    assert error.reason == :authentication_failed
    assert error.message =~ "ecto_encrypted_records.secret (id=#{record.id})"
  end

  test "validates the schema, field, primary key, and options" do
    assert_raise ArgumentError, ~r/must have exactly one primary key/, fn ->
      Rotate.run(TestRepo, NoPrimaryKeyRecord, :secret)
    end

    assert_raise ArgumentError, ~r/does not use Encrypted/, fn ->
      Rotate.run(TestRepo, PlainRecord, :secret)
    end

    assert_raise ArgumentError, ~r/is not a field/, fn ->
      Rotate.run(TestRepo, TestRecordV2, :missing)
    end

    assert_raise ArgumentError, ~r/batch_size must be a positive integer/, fn ->
      Rotate.run(TestRepo, TestRecordV2, :secret, batch_size: 0)
    end

    assert_raise ArgumentError, "unknown rotation options: [:lock]", fn ->
      Rotate.run(TestRepo, TestRecordV2, :secret, lock: true)
    end
  end

  defp key_id(id) do
    %{rows: [[key_id]]} =
      SQL.query!(
        TestRepo,
        "SELECT get_byte(secret, 1) FROM ecto_encrypted_records WHERE id = $1",
        [id]
      )

    key_id
  end

  defp key_id_in_schema(schema_name, id) do
    %{rows: [[key_id]]} =
      SQL.query!(
        TestRepo,
        "SELECT get_byte(secret, 1) FROM #{schema_name}.ecto_encrypted_records WHERE id = $1",
        [id]
      )

    key_id
  end
end
