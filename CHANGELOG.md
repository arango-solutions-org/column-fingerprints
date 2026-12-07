# Changelog

## 0.1.1 (2026-12-07)

- A rule now keeps what it was built from: `FingerprintSpec.regex` (Python syntax,
  applied after preprocessing), `preprocess`, and `dictionary`, the closed code list a
  whole value must be on, with the list itself as `codes`. A caller can restate a rule
  elsewhere, for example as a SHACL shape, without reading the rules file.
- `spec_by_id`: the rule behind a match's `spec_id`.
- No rule and no result changed.

## 0.1.0 (2026-12-04)

First release. Moved out of Arango-OntoExract, where it named column types for schema
naming and fed the personal-data screen, so other tools can use the same rules.

- `fingerprint_column`: 46 types in three tiers (check digit or strict syntax, closed
  code list, fixed-length code that needs a header hint or format evidence).
- `pii_value_kind`: labels one value as personal data.
- Rules in `fingerprints.yaml`, loaded and checked at import.
- Results are the same as the code it replaces.
