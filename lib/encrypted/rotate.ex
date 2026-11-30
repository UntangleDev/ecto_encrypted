defmodule Encrypted.Rotate do
  @moduledoc """
  Re-encrypts one encrypted field with its active key.

  The runner reads rows in primary-key order, decrypts and re-encrypts each
  batch outside a write transaction, and then commits the batch updates in one
  transaction. It does not lock rows while it runs cryptography. Instead, each
  update includes `WHERE field = ^old_ciphertext`. PostgreSQL writes the
  replacement only if the stored bytes still match the bytes that the runner
  read.

  This optimistic check is safe because the database stores the complete
  ciphertext bytes. A concurrent application write changes those bytes and
  makes the rotation update affect zero rows. The runner then leaves the
  concurrent value intact. Run the rotation again before removing an old key
  so that rows skipped during concurrent writes are checked again.

  Query shapes beyond plain `where` clauses are rejected. Ordering, limits,
  joins, explicit locks, table-name overrides, and other structural expressions
  would change the runner's keyset-pagination semantics or target table.
  """

  import Ecto.Query

  alias Encrypted.{
    Context,
    Crypto,
    Envelope,
    Error,
    Key,
    KeyRing,
    Params,
    TypeMetadata
  }

  alias Encrypted.Rotate.Result

  @default_batch_size 100
  @default_sleep 0
  @default_timeout 15_000
  @allowed_options [:batch_size, :on_batch, :query, :sleep, :timeout]

  @doc """
  Re-encrypts `field` in `schema` and returns an `Encrypted.Rotate.Result`.

  The field must use `Encrypted`, and the schema must have exactly one
  primary key.

  ## Options

    * `:batch_size` — rows read per batch; defaults to 100
    * `:timeout` — transaction and query timeout in milliseconds; defaults to 15 seconds
    * `:query` — a query containing only `where` clauses on `schema`
    * `:sleep` — non-negative integer milliseconds to wait between batches; defaults to 0
    * `:on_batch` — optional 1-arity function called after each non-empty batch with
      that batch's `Encrypted.Rotate.Result`

  Rows already using the active key are counted in `already_active` and left
  unchanged. A row changed by another writer after selection is counted in
  `skipped` and left unchanged because its ciphertext no longer matches the
  optimistic update predicate. Confirm that both `updated == 0` and
  `skipped == 0` on a verification scan before removing an old key.
  """
  @spec run(module(), module(), atom(), keyword()) :: Result.t()
  def run(repo, schema, field, options \\ [])

  def run(repo, schema, field, options)
      when is_atom(repo) and is_atom(schema) and is_atom(field) and is_list(options) do
    validate_options!(options)

    params = field_params!(schema, field)
    primary_key = primary_key!(schema)
    query = options |> Keyword.get(:query, schema) |> Ecto.Queryable.to_query()
    validate_query!(query, schema)

    batch_size =
      positive_integer!(Keyword.get(options, :batch_size, @default_batch_size), :batch_size)

    timeout = positive_integer!(Keyword.get(options, :timeout, @default_timeout), :timeout)
    sleep = non_neg_integer!(Keyword.get(options, :sleep, @default_sleep), :sleep)
    on_batch = validate_on_batch!(Keyword.get(options, :on_batch))
    crypto = resolve_crypto!(params)

    state = %{
      repo: repo,
      schema: schema,
      field: field,
      primary_key: primary_key,
      query: query,
      batch_size: batch_size,
      timeout: timeout,
      sleep: sleep,
      on_batch: on_batch,
      from_prefix: query.from.prefix,
      query_prefix: query.prefix,
      crypto: crypto
    }

    initial_result = %Result{updated: 0, skipped: 0, already_active: 0}
    loop(state, nil, initial_result)
  end

  def run(_repo, _schema, _field, _options) do
    raise ArgumentError,
          "rotation requires repo, schema, and field atoms followed by a keyword list"
  end

  defp loop(state, cursor, total) do
    records =
      state
      |> batch_query(cursor)
      |> state.repo.all(timeout: state.timeout)

    case records do
      [] ->
        total

      _ ->
        {updates, already_active} = prepare_batch(state, records)
        updated = apply_updates!(state, updates)
        skipped = length(updates) - updated

        batch_result = %Result{
          updated: updated,
          skipped: skipped,
          already_active: already_active
        }

        maybe_on_batch(state.on_batch, batch_result)
        next_total = add_results(total, batch_result)
        {next_cursor, _ciphertext} = List.last(records)

        if length(records) < state.batch_size do
          next_total
        else
          maybe_sleep(state.sleep)
          loop(state, next_cursor, next_total)
        end
    end
  end

  defp batch_query(state, cursor) do
    state.query
    |> where([row], not is_nil(field(row, ^state.field)))
    |> after_cursor(state.primary_key, cursor)
    |> order_by([row], asc: field(row, ^state.primary_key))
    |> limit(^state.batch_size)
    |> select(
      [row],
      {
        field(row, ^state.primary_key),
        type(field(row, ^state.field), :binary)
      }
    )
  end

  defp after_cursor(query, _primary_key, nil), do: query

  defp after_cursor(query, primary_key, cursor) do
    where(query, [row], field(row, ^primary_key) > ^cursor)
  end

  # Run envelope decoding, decryption, and encryption before opening the batch
  # write transaction so PostgreSQL does not hold row locks during cryptography.
  defp prepare_batch(state, records) do
    {updates, already_active} =
      Enum.reduce(records, {[], 0}, fn record, {updates, already_active} ->
        case prepare_record(state, record) do
          {:update, update} -> {[update | updates], already_active}
          :already_active -> {updates, already_active + 1}
        end
      end)

    {Enum.reverse(updates), already_active}
  end

  defp prepare_record(state, {primary_key, old_ciphertext}) do
    location = record_location(state, primary_key)
    envelope = Envelope.decode!(old_ciphertext, location)

    if envelope.key_id == state.crypto.active_key_id do
      :already_active
    else
      old_key = fetch_derived_key!(state.crypto.keys, envelope.key_id, location)
      plaintext = Crypto.decrypt(envelope, old_key, state.crypto.aad, location)

      new_ciphertext =
        Crypto.encrypt(
          plaintext,
          state.crypto.active_key,
          state.crypto.active_key_id,
          :crypto.strong_rand_bytes(12),
          state.crypto.aad
        )

      {:update, {primary_key, old_ciphertext, new_ciphertext}}
    end
  end

  defp apply_updates!(_state, []), do: 0

  defp apply_updates!(state, updates) do
    transaction_result =
      state.repo.transaction(
        fn ->
          Enum.count(updates, fn {primary_key, old_ciphertext, new_ciphertext} ->
            update_if_unchanged(state, primary_key, old_ciphertext, new_ciphertext)
          end)
        end,
        timeout: state.timeout
      )

    case transaction_result do
      {:ok, written} ->
        written

      {:error, _reason} ->
        raise Error,
          reason: :rotation_transaction_failed,
          message:
            "encrypted-field rotation transaction rolled back for #{state.crypto.location}; " <>
              "verify database availability and rerun rotation"
    end
  end

  defp update_if_unchanged(state, primary_key, old_ciphertext, new_ciphertext) do
    update_query =
      state.schema
      |> Ecto.Queryable.to_query()
      |> put_prefixes(state.from_prefix, state.query_prefix)
      |> where([row], field(row, ^state.primary_key) == ^primary_key)
      |> where([row], type(field(row, ^state.field), :binary) == ^old_ciphertext)
      |> update(
        [row],
        set: [{^state.field, type(^new_ciphertext, :binary)}]
      )

    case state.repo.update_all(update_query, [], timeout: state.timeout) do
      {1, _} ->
        true

      {0, _} ->
        false

      {count, _} ->
        raise Error,
          reason: {:rotation_updated_multiple_rows, count},
          message:
            "encrypted-field rotation updated #{count} rows for #{record_location(state, primary_key)}; " <>
              "stop the run and verify the primary key constraint"
    end
  end

  # Copy both from.prefix and query.prefix from the validated batch query so
  # updates always target the same schema prefix as reads, even when the query
  # overrides @schema_prefix.
  defp put_prefixes(%Ecto.Query{from: from} = query, from_prefix, query_prefix) do
    %{query | prefix: query_prefix, from: %{from | prefix: from_prefix}}
  end

  defp resolve_crypto!(%Params{} = params) do
    context = Context.resolve!(params)
    location = Context.format_location(context)
    keys = KeyRing.all_keys!(params)
    active_key_id = KeyRing.active_key_id!(params, keys)

    derived_keys =
      Map.new(keys, fn {key_id, source} ->
        master_key = Key.resolve!(source)
        {key_id, Key.derive_normalized!(master_key, context)}
      end)

    %{
      keys: derived_keys,
      active_key_id: active_key_id,
      active_key: Map.fetch!(derived_keys, active_key_id),
      aad: Context.aad(context),
      location: location
    }
  end

  defp fetch_derived_key!(keys, key_id, location) do
    case Map.fetch(keys, key_id) do
      {:ok, key} ->
        key

      :error ->
        raise Error,
          reason: {:unknown_key_id, key_id},
          message:
            "encrypted field envelope for #{location} references key ID #{key_id}, " <>
              "but that key is not configured; restore key ID #{key_id} before rotating this field"
    end
  end

  defp record_location(state, primary_key) do
    "#{state.crypto.location} (#{state.primary_key}=#{inspect(primary_key)})"
  end

  defp field_params!(schema, field) do
    unless Code.ensure_loaded?(schema) and function_exported?(schema, :__schema__, 2) do
      raise ArgumentError, "#{inspect(schema)} is not an Ecto schema"
    end

    field_type = schema.__schema__(:type, field)

    case TypeMetadata.params(field_type) do
      {:ok, params} ->
        params

      :error when is_nil(field_type) ->
        raise ArgumentError, "#{inspect(field)} is not a field in #{inspect(schema)}"

      :error ->
        raise ArgumentError,
              "#{inspect(schema)}.#{field} does not use Encrypted"
    end
  end

  defp primary_key!(schema) do
    case schema.__schema__(:primary_key) do
      [primary_key] ->
        primary_key

      primary_keys ->
        raise ArgumentError,
              "#{inspect(schema)} must have exactly one primary key for rotation, " <>
                "got: #{inspect(primary_keys)}"
    end
  end

  defp positive_integer!(value, _name) when is_integer(value) and value > 0, do: value

  defp positive_integer!(value, name) do
    raise ArgumentError, "#{name} must be a positive integer, got: #{inspect(value)}"
  end

  defp non_neg_integer!(value, _name) when is_integer(value) and value >= 0, do: value

  defp non_neg_integer!(value, name) do
    raise ArgumentError, "#{name} must be a non-negative integer, got: #{inspect(value)}"
  end

  defp validate_on_batch!(nil), do: nil
  defp validate_on_batch!(fun) when is_function(fun, 1), do: fun

  defp validate_on_batch!(value) do
    raise ArgumentError, "on_batch must be a 1-arity function, got: #{inspect(value)}"
  end

  defp maybe_on_batch(nil, _batch_result), do: :ok
  defp maybe_on_batch(fun, batch_result), do: fun.(batch_result)

  defp maybe_sleep(0), do: :ok
  defp maybe_sleep(ms), do: Process.sleep(ms)

  defp add_results(%Result{} = total, %Result{} = batch) do
    %Result{
      updated: total.updated + batch.updated,
      skipped: total.skipped + batch.skipped,
      already_active: total.already_active + batch.already_active
    }
  end

  defp validate_options!(options) do
    unless Keyword.keyword?(options) do
      raise ArgumentError, "rotation options must be a keyword list"
    end

    case Keyword.keys(options) -- @allowed_options do
      [] -> :ok
      unknown -> raise ArgumentError, "unknown rotation options: #{inspect(unknown)}"
    end
  end

  defp validate_query!(%Ecto.Query{from: %{source: {source, schema}}} = query, schema) do
    expected_source = schema.__schema__(:source)

    if source != expected_source do
      raise ArgumentError,
            "rotation :query must select from #{inspect(schema)} table #{inspect(expected_source)}, " <>
              "got: #{inspect(source)}"
    end

    unsupported =
      [
        joins: query.joins,
        group_by: query.group_bys,
        having: query.havings,
        distinct: query.distinct,
        select: query.select,
        order_by: query.order_bys,
        limit: query.limit,
        offset: query.offset,
        lock: query.lock,
        preload: query.preloads,
        associations: query.assocs,
        combinations: query.combinations,
        windows: query.windows,
        updates: query.updates,
        ctes: query.with_ctes,
        hints: query.from.hints
      ]
      |> Enum.reject(fn {_name, expression} -> expression in [nil, [], %{}] end)
      |> Keyword.keys()

    if unsupported != [] do
      raise ArgumentError,
            "rotation :query may only contain where clauses; unsupported expressions: " <>
              inspect(unsupported)
    end
  end

  defp validate_query!(%Ecto.Query{}, schema) do
    raise ArgumentError, "rotation :query must select from #{inspect(schema)}"
  end
end
