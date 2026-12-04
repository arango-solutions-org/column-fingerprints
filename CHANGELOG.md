# Changelog

## 0.1.0 (2026-12-04)

First release. Moved out of Arango-OntoExract, where it named column types for schema
naming and fed the personal-data screen, so other tools can use the same rules.

- `fingerprint_column`: 46 types in three tiers (check digit or strict syntax, closed
  code list, fixed-length code that needs a header hint or format evidence).
- `pii_value_kind`: labels one value as personal data.
- Rules in `fingerprints.yaml`, loaded and checked at import.
- Results are the same as the code it replaces.
