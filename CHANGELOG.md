# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.2.0 - 2026-11-30

### Breaking changes

- Return `%Encrypted.Rotate.Result{updated:, skipped:, already_active:}` from
  `Encrypted.Rotate.run/4` instead of an integer count so verification scans
  can confirm that both `updated == 0` and `skipped == 0`.
- Remove the `:default` key source and `config :ecto_encrypted, :master_key`
  indirection; configure each key source directly in `:keys`.
- Reject non-nil `:default` values, `primary_key: true`, `virtual: true`,
  composite field types (`{:array, Encrypted}` and `{:map, Encrypted}`),
  explicit `keys: :default` or `active_key_id: :default`, partial per-field
  key rings, invalid `key_context` parts, and invalid key source shapes while
  compiling the schema.
- Report malformed runtime `:keys` and `:active_key_id` configuration with
  `Encrypted.Error` (`:invalid_key_ring` and `:invalid_active_key_id`) instead
  of `ArgumentError`, without echoing configured values.

### Added

- Add optional `:sleep` (milliseconds between batches) and `:on_batch`
  (1-arity callback receiving each batch's `%Encrypted.Rotate.Result{}`)
  options to `Encrypted.Rotate.run/4`.
- Include safe table and storage-column context (and row primary key during
  rotation) in `Encrypted.Error` messages without exposing plaintext, key
  material, or ciphertext.

### Fixed

- Preserve both `from.prefix` and `query.prefix` overrides on rotation update
  queries so rotation always writes to the same PostgreSQL schema prefix it
  reads from.
- Reject table-source overrides in rotation `:query`.
- Read batches and run decryption and re-encryption outside batch write
  transactions in `Encrypted.Rotate`, and raise `Encrypted.Error`
  (`:rotation_transaction_failed`) if a batch transaction rolls back.
- Reject empty `{:system, ""}` environment-variable names.
- Remove redundant per-row ring scanning, double context normalization, and
  double key decoding on normal reads and writes.
- Update locked dependencies to clear security advisories.

## 0.1.0 - 2026-08-13

- Add AES-256-GCM authenticated, non-deterministic encryption through the
  `Encrypted` `Ecto.ParameterizedType`.
- Add the version 1 binary envelope with authenticated header, table, and
  storage-column context.
- Add runtime key rings, per-field HKDF-SHA-384 key derivation, and active-key
  rotation.
- Add optimistic, batched, keyset-paginated PostgreSQL rotation in
  `Encrypted.Rotate`.
- Require every encrypted field to declare `redact: true` or `redact: false`
  and reject embedded-schema declarations and embedded serialization.
- Add pinned format vectors, property tests, and PostgreSQL integration tests.
