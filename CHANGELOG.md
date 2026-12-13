# Changelog

## 0.2.0 (2026-12-12)

- `FingerprintSpec.fully_expressed`: `True` when `preprocess`, `regex` and `codes` are
  the whole rule. Most rules also run a check digit, range or partial check that they
  do not carry, so a rule restated from its regex alone was looser than the library's,
  with nothing to say so. `validator_hook` names that check.
- `codes` is now fixed when the rule is built, so it is always the list the validator
  checks. It used to read `DICTIONARIES` again on each access and could drift from the
  validator if that dict was changed.
- IANA time zones are now a code list (`DICTIONARIES["iana_timezone"]`), so the rule
  can be restated as one. Same zones, same results.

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
