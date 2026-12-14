# Changelog

## 0.3.0 (2026-12-13)

- Every rule's `regex` now means the same in Python and in XPath, the syntax of SHACL's
  `sh:pattern`, so a caller can copy it as it is. 31 of the 43 regexes changed: `\d`
  became `[0-9]`, `(?:...)` became `(...)`, `\s` became ` \t\n\r`, the URL scheme is
  spelled out in both cases instead of using `(?i)`, and the US ZIP rule no longer
  uses a look-ahead. The UEI rule's "no nine-digit run" check moved from a look-ahead
  into a validator (`func:sam_uei`), so that rule now reports `fully_expressed=False`.
  Patterns are matched against the whole value.
- `portable_regex_problem(regex)` says why a pattern would read differently in XPath.
  A rule whose regex fails it now fails at import.
- Results: a digit from another script (such as Arabic-Indic) is no longer accepted
  as a digit; before, an SSN, IPv4 address, NPI or ZIP code containing one could match.
  An email or URL containing a vertical tab, a form feed or a Unicode space now passes
  the regex, since XPath's `\s` does not cover those. Compared on about 110,000 values,
  those were the only differences.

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
