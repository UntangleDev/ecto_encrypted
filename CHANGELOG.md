# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.1.0 - 2026-11-30

- Add AES-256-GCM authenticated, non-deterministic encryption through the
  `Encrypted` `Ecto.ParameterizedType`.
- Add the version 1 binary envelope with authenticated header, table, and
  storage-column context.
- Add runtime key rings, per-field HKDF-SHA-384 key derivation, and active-key
  rotation.
- Add optimistic, batched, keyset-paginated PostgreSQL rotation in
  `Encrypted.Rotate` returning `%Encrypted.Rotate.Result{}`, with optional
  `:sleep` pacing, `:on_batch` progress callbacks, schema-prefix preservation,
  and cryptography outside batch write transactions.
- Require every encrypted field to declare an explicit `:redact` decision and
  reject unsupported embedded schemas, composite types, non-nil `:default`
  values, `primary_key: true`, and `virtual: true` at schema compile time.
- Add `Encrypted.Error` with matchable runtime reasons and safe operator
  context without exposing plaintext, key material, or ciphertext.
- Add pinned format vectors, property tests, unit tests, and PostgreSQL
  integration tests across Ecto 3.11 and later releases.
