defmodule Encrypted.RotateUnitTest do
  use ExUnit.Case, async: true

  import Ecto.Query

  alias Encrypted.{
    Error,
    NoPrimaryKeyRecord,
    PlainRecord,
    PrefixedRecordV1,
    PrefixedRecordV2,
    Rotate,
    TestRecordV1,
    TestRecordV2
  }

  defmodule FakeRepo do
    def all(query, opts) do
      handler = Process.get({__MODULE__, :all})
      handler.(query, opts)
    end

    def transaction(fun, opts) do
      handler = Process.get({__MODULE__, :transaction})
      handler.(fun, opts)
    end

    def update_all(query, updates, opts) do
      handler = Process.get({__MODULE__, :update_all})
      handler.(query, updates, opts)
    end
  end

  test "validates schema, field, primary key, options, and query shapes without PostgreSQL" do
    assert_raise ArgumentError, ~r/must have exactly one primary key/, fn ->
      Rotate.run(FakeRepo, NoPrimaryKeyRecord, :secret)
    end

    assert_raise ArgumentError, ~r/does not use Encrypted/, fn ->
      Rotate.run(FakeRepo, PlainRecord, :secret)
    end

    assert_raise ArgumentError, ~r/is not a field/, fn ->
      Rotate.run(FakeRepo, TestRecordV2, :missing)
    end

    assert_raise ArgumentError, ~r/batch_size must be a positive integer/, fn ->
      Rotate.run(FakeRepo, TestRecordV2, :secret, batch_size: 0)
    end

    assert_raise ArgumentError, "unknown rotation options: [:lock]", fn ->
      Rotate.run(FakeRepo, TestRecordV2, :secret, lock: true)
    end

    table_override = from(record in {"other_table", TestRecordV2}, where: record.id > 0)

    assert_raise ArgumentError,
                 ~r/must select from Encrypted\.TestRecordV2 table "ecto_encrypted_records"/,
                 fn ->
                   Rotate.run(FakeRepo, TestRecordV2, :secret, query: table_override)
                 end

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
        Rotate.run(FakeRepo, TestRecordV2, :secret, query: query)
      end
    end)
  end

  test "preserves from.prefix and query.prefix overrides on update queries" do
    v1_type = PrefixedRecordV1.__schema__(:type, :secret)
    {:ok, v1_ciphertext} = Ecto.Type.dump(v1_type, "tenant b secret")
    test_pid = self()

    Process.put({FakeRepo, :all}, fn query, _opts ->
      send(test_pid, {:read_prefixes, query.from.prefix, query.prefix})
      [{11, v1_ciphertext}]
    end)

    Process.put({FakeRepo, :transaction}, fn fun, _opts ->
      {:ok, fun.()}
    end)

    Process.put({FakeRepo, :update_all}, fn query, [], _opts ->
      send(test_pid, {:update_prefixes, query.from.prefix, query.prefix})
      {1, nil}
    end)

    override_query = from(record in PrefixedRecordV2, prefix: "ecto_encrypted_tenant_b")

    assert Rotate.run(FakeRepo, PrefixedRecordV2, :secret, query: override_query) == 1

    assert_received {:read_prefixes, "ecto_encrypted_tenant_b", nil}
    assert_received {:update_prefixes, "ecto_encrypted_tenant_b", nil}
  end

  test "reads and runs cryptography outside transactions and skips transactions when no row needs rotation" do
    v2_type = TestRecordV2.__schema__(:type, :secret)
    {:ok, already_v2} = Ecto.Type.dump(v2_type, "already current")
    test_pid = self()

    Process.put({FakeRepo, :all}, fn _query, _opts ->
      send(test_pid, :read_outside_tx)
      [{1, already_v2}]
    end)

    Process.put({FakeRepo, :transaction}, fn _fun, _opts ->
      send(test_pid, :unexpected_transaction)
      {:ok, 0}
    end)

    assert Rotate.run(FakeRepo, TestRecordV2, :secret) == 0
    assert_received :read_outside_tx
    refute_received :unexpected_transaction
  end

  test "optimistically skips rows modified concurrently and handles transaction rollbacks" do
    v1_type = TestRecordV1.__schema__(:type, :secret)
    {:ok, v1_ciphertext} = Ecto.Type.dump(v1_type, "old secret")

    Process.put({FakeRepo, :all}, fn _query, _opts ->
      [{7, v1_ciphertext}]
    end)

    Process.put({FakeRepo, :transaction}, fn fun, _opts ->
      {:ok, fun.()}
    end)

    Process.put({FakeRepo, :update_all}, fn _query, [], _opts ->
      {0, nil}
    end)

    assert Rotate.run(FakeRepo, TestRecordV2, :secret) == 0

    Process.put({FakeRepo, :transaction}, fn _fun, _opts ->
      {:error, :rolled_back}
    end)

    error =
      assert_raise Error, fn ->
        Rotate.run(FakeRepo, TestRecordV2, :secret)
      end

    assert error.reason == :rotation_transaction_failed
    assert error.message =~ "ecto_encrypted_records.secret"
  end

  test "rotation failures include table, column, and primary key without opening a write transaction" do
    v1_type = TestRecordV1.__schema__(:type, :secret)
    {:ok, <<version, _id, rest::binary>>} = Ecto.Type.dump(v1_type, "secret")
    test_pid = self()

    Process.put({FakeRepo, :transaction}, fn _fun, _opts ->
      send(test_pid, :unexpected_transaction)
      {:ok, 0}
    end)

    Process.put({FakeRepo, :all}, fn _query, _opts ->
      [{42, <<version, 99, rest::binary>>}]
    end)

    unknown_key =
      assert_raise Error, fn ->
        Rotate.run(FakeRepo, TestRecordV2, :secret)
      end

    assert unknown_key.reason == {:unknown_key_id, 99}
    assert unknown_key.message =~ "ecto_encrypted_records.secret (id=42)"
    refute_received :unexpected_transaction

    Process.put({FakeRepo, :all}, fn _query, _opts ->
      [{43, <<1, 1, 2, 3>>}]
    end)

    malformed =
      assert_raise Error, fn ->
        Rotate.run(FakeRepo, TestRecordV2, :secret)
      end

    assert malformed.reason == :malformed_envelope
    assert malformed.message =~ "ecto_encrypted_records.secret (id=43)"
    refute_received :unexpected_transaction
  end
end
