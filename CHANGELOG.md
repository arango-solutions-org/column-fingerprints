# Changelog

## 0.8.0 (2026-12-28)

Two types for dates without separators: 70 types in all.

- `compact_date` (`20201231`). The date must exist, so ordinary 8-digit numbers do not
  fit: 1 in 600 is a date. Without a column name that suggests a date, the column needs
  three different dates.
- `compact_timestamp` (`20201231143000`, `20201231T143000Z`, `20201231 14:30`), with
  minutes or seconds, a fraction and an offset. Digits alone need a column name that
  suggests a time, because `202012310001` is usually a date and a counter.
- `0` and zeros throughout (`00000000`), which SAP and data warehouses store for no date,
  count as null markers in these two types. A rule can now list its own with
  `null_values`.
- `validator_without_header` now applies on top of the rule's `regex`. No existing type
  changes.

Not covered: `31122020`, two-digit years (`201231`), a year and month (`202012`), and
hours without minutes.

## 0.7.0 (2026-12-28)

Eight types for dates with an English month name: 68 types in all. The name settles
the order of day and month, so none of them needs to compare the column's values.

- `mdy_text_date` (`August 14, 2020`, `Aug 14 2020`, `Fri Aug 14 2020`) and
  `dmy_text_date` (`14 August 2020`, `14-Aug-2020`, `14AUG2020`).
- `dmy_short_text_date` (`14-Aug-20`), for two-digit years.
- `mdy_text_timestamp`, `dmy_text_timestamp` and `dmy_short_text_timestamp`: the same,
  followed by a time.
- `rfc5322_timestamp` (`Fri, 14 Aug 2020 14:30:00 GMT`), as email and HTTP headers write
  it, and `ctime_timestamp` (`Fri Aug 14 14:30:00 2020`), as C and Unix do.

The date must exist, and a weekday must be the date's own. Their `preprocess` upper-cases
the value and their `regex` expects upper case.

Not covered: month names in other languages, a month and year alone (`May 2020`), dates
without separators (`20201231`), 12-hour times on their own, and coordinates in degrees
and minutes.

## 0.6.0 (2026-12-26)

Eight more date formats: 60 types in all.

- `mdy_short_date` (`12/31/20`) and `dmy_short_date` (`31/12/20`, `31.12.20`), for
  two-digit years. `16/08/14` may also have its year first, so a day-first column that
  could be read that way gets no type.
- `ymd_date` (`2020/12/31`).
- `mdy_timestamp`, `dmy_timestamp`, `ymd_timestamp`, and `mdy_short_timestamp` and
  `dmy_short_timestamp` for two-digit years: a date and a time, on a 24-hour clock or
  with AM or PM.

Changed:

- `iso_timestamp` no longer needs seconds: `2020-01-01 14:30` matches. Its `regex`
  changed to say so.

Not covered: dates with the month's name (`26-Oct-12`, `Jan 1 2000`), dates without
separators (`20201231`), 12-hour times on their own, and coordinates in degrees and
minutes.

## 0.5.0 (2026-12-25)

Six new types: 52 in all.

- `mdy_date` (`12/31/2020`) and `dmy_date` (`31/12/2020`, `31.12.2020`). A column where
  every value fits both orders, or that mixes them, gets no type.
- `iso_time`: a 24-hour time of day, `09:41` or `09:41:00`.
- `year`, `latitude` and `longitude`, when the column name says so.

Changed results for existing types:

- Dates with dots (`31.12.2020`) were called semantic versions. They are now `dmy_date`.
- A date such as `12-31-2020` is no longer a phone number in a column whose name looks
  like a phone's. `cancelled` does, because it contains "cell". `pii_value_kind` and
  `is_phone` follow the same rule.

Added:

- `COLUMN_CHECK_HOOKS`, and rule settings `column_check`, `header_exclusions`,
  `last_word_priors` and `table_prior`.
- Labels for the 9 BIRD columns that hold one of the new types. The rules were written
  with BIRD in view. On about 2,900 columns of other public and sample data, not used to
  write them, every new match was right when read by hand and no existing type changed.
  One threshold was lowered after seeing that data.

Not covered: two-digit years (`12/31/20`), a date with a time after it
(`12/31/2020 14:30`), `2020/12/31`, 12-hour times and coordinates in degrees and minutes.

## 0.4.0 (2026-12-25)

Fewer wrong matches and fewer missed columns. No type was added, removed or renamed, but
results change, so check any column you rely on.

No longer matched:

- Phone: without a phone-like column name, a value needs a leading `+`, an area code in
  parentheses, or a full 3-3-4 number. Year ranges (`2014-2015`), part numbers
  (`123-4567`) and grouped amounts (`1 234 567`) were called phone numbers, which is
  high-level personal data. `pii_value_kind` follows the same rule, so it no longer
  labels a local number (`555-0100`) unless you pass the column name.
- US ZIP: a leading zero no longer counts as evidence, since zero-padded ids have one.
  Without a ZIP-like column name, at least a tenth of the values, and two different ones,
  must be ZIP+4.
- IPv4: not in a column named as a version, release or build.
- Code lists: without a column name to go by, codes that are also everyday words (`IS`,
  `TO`, `ALL`) do not count towards the distinct codes needed.
- One value repeated is no longer enough for a payment card, ISIN, ORCID, VIN, container
  or CAS number, unless the column name says so. Their check digit passes about one
  random number in ten.

Newly matched:

- Null markers (`N/A`, `-`, `null`, `unknown`, ...) are left out of the match rate, and
  counted in `FingerprintMatch.placeholder_count`.
- With a column name that says what they are, codes read as decimals (`10001.0`) and ZIP
  codes that lost a leading zero, counted in `FingerprintMatch.repaired_count`. Those
  stored values do not fit the rule's `regex`.
- A code list column that holds one code throughout, such as a `State` that is always
  `CA`, if its name says what it is.

Added:

- `pii_value_kind(value, column_name=...)`.
- `PLACEHOLDERS`, `COLUMN_REPAIR_HOOKS`, and rule settings `validator_without_header`,
  `header_conflicts`, `constant_priors` and `column_repair`.
- A labelled set of columns that runs with the tests, and labels for the 11 BIRD
  databases. On those (798 columns), 0.3.0 gave 2 wrong types and missed 4; this version
  matches every label. The rules were adjusted with these columns in view, so expect a
  lower score on data they have not seen.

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
