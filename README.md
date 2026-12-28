# column-fingerprints

Recognise standard identifiers, codes and formats from a sample of a column's values: an
IBAN, an ISIN, a vehicle identification number, an ISO country code, a UUID, an ISO 8601
date, and 64 more. Where a standard has a check digit, the check digit is verified, so a
column of random 12-character strings is not called an ISIN.

It works on plain strings, so it serves any source: a SQL table, a CSV file, or a field
in a document database. It needs only PyYAML and `tzdata`.

```bash
pip install column-fingerprints
```

## Use

Name the type a column holds:

```python
from column_fingerprints import fingerprint_column

match = fingerprint_column("account", ["GB82WEST12345698765432", "DE89370400440532013000"])
match.spec_id    # "iban"
match.standard   # "ISO 13616 / Mod 97-10"
match.is_pii     # True
match.summary()  # "IBAN (ISO 13616 / Mod 97-10; 100% of 2 values)"
```

`fingerprint_column` returns `None` when no type is clear. `summary()` names the type
without repeating any value, so it can describe a column whose values must not be shown,
for example in a prompt to a language model.

Check one value for personal data:

```python
from column_fingerprints import pii_value_kind

pii_value_kind("123-45-6789")   # "social-security number"
pii_value_kind("000-45-6789")   # None: area 000 is never issued
```

Pass the column's name if you have it, because some values are only clear with one:

```python
pii_value_kind("555-0100")                              # None: could be a part number
pii_value_kind("555-0100", column_name="work_phone")    # "phone number"
pii_value_kind("1.2.3.4")                               # "IP address"
pii_value_kind("1.2.3.4", column_name="app_version")    # None
```

Without a name, a phone number needs a leading `+`, an area code in parentheses, or a
full North American 3-3-4 number. Other national formats (`020 7946 0958`) are missed.

How many such values make a column sensitive is the caller's decision.

Read the rule behind a match, to restate it elsewhere (a SHACL shape, a database CHECK):

```python
from column_fingerprints import spec_by_id

rule = spec_by_id("iso_currency")
rule.regex        # "^[A-Z]{3}$", applied to the whole value after rule.preprocess
rule.preprocess   # ("trim",)
"USD" in rule.codes  # True: the closed list a whole value must be on
```

`codes` is `None` unless the whole value must be on a list. Check `fully_expressed`
before restating a rule: when it is `False`, the rule also runs a check that `regex` and
`codes` do not carry, such as a check digit, a range or a check of part of the value.
`validator_hook` names that check (`"checksum:iban_mod97"`, `"func:phone"`) and
`standard` names the standard it comes from. A rule restated from `regex` alone accepts
values this one rejects.

```python
iban = spec_by_id("iban")
iban.fully_expressed  # False
iban.validator_hook   # "checksum:iban_mod97"
```

Every `regex` means the same in Python and in XPath, the regular-expression syntax of
SHACL's `sh:pattern`, so it can be copied as it is. It is anchored with `^` and `$`,
writes digits as `[0-9]` and whitespace as ` \t\n\r`, and has no `(?...)` groups,
flags or look-arounds. `portable_regex_problem(regex)` checks a pattern of your own
against the same rules.

## Nulls and damaged codes

Text that stands for a missing value (`N/A`, `-`, `null`, `unknown` and others, listed in
`PLACEHOLDERS`) is left out of the match rate and counted in `match.placeholder_count`.
`NA` still counts as Namibia in a country column.

When the column name says what the codes are, codes damaged by being stored as numbers
are recognised too: `10001.0`, or a ZIP code whose leading zero is gone (`2138`, in a
column named `zip` where most values still have five digits). `match.repaired_count` says
how many.

Both counts matter if you restate the rule as a constraint. When either is above zero,
some stored values do not fit the rule's `regex`.

## Dates, times, years and positions

- **Dates** written `12/31/2020` or `31/12/2020` match only when the values show which
  part is the month. If every value fits both orders (`03/04/2020`), or the two orders
  are mixed, no type is returned. Dots (`31.12.2020`) are always read day first.
  `2020/12/31` needs no such check.
- **Two-digit years** (`12/31/20`) are types of their own, since the century is a guess.
  `16/08/14` could also be 14 August 2016, so a day-first column needs a last part no day
  can have (`00` or above 31), or more different days than years. Without a column name
  that suggests a date, only slashes count.
- **Dates with a time** (`12/31/2020 14:30`, `12/31/2020 2:30 PM`) follow the same rules.
- **Month names** (`August 14, 2020`, `14-Aug-2020`, `14-Aug-20`) must be English, whole
  or shortened, in any case. The name settles the order, so these match without comparing
  values. The date must exist, and a weekday (`Fri Aug 14 2020`) must be the right one. A
  month and year alone (`May 2020`) is not a date.
- **Dates without separators** (`20201231`) must exist. Without a column name that suggests
  a date, there must be three different ones. `0` and `00000000` count as null markers. A
  time may follow (`20201231143000`, `20201231T143000Z`); unless a `T` or a colon marks it,
  the column name must suggest a time, because `202012310001` is often a date and a counter.
- **Times** are 24-hour (`09:41`, `09:41:00`). Without a column name that suggests a
  time, the seconds must be there. A name that suggests a length (`duration`,
  `run_time`), or a column where every value starts with `00:`, does not match.
- **Years** (1000 to 2099), **latitude** and **longitude** are plain numbers, so the
  column name must say what they are. At least a quarter of the coordinates must have
  decimals.

## How it avoids false matches

Each type sits in one of three tiers:

| Tier | What it takes to match |
| --- | --- |
| `checksum` | A check digit or a strict syntax (RFC, ISO). At least 95% of the values must pass. |
| `dictionary` | A small closed list, such as ISO 4217 currencies. At least 95% must be on the list and enough distinct codes must appear, not counting codes that are also everyday words (`IS`, `TO`, `ALL`). A column that holds one code throughout matches only if its name says what it is (`state`, `country`). When two lists fit equally (`CA`, `DE`, `IN` are both US states and countries) and the column name does not settle it, no type is returned. |
| `prior_required` | A fixed-length code that ordinary numbers also fit, such as a 9-digit routing number or a 5-digit ZIP code. The column name must say so (`routing`, `zip`, `year`), or the values must carry the format's own mark (ZIP+4, a hyphenated EIN). |

## Types

| Type | Standard | Tier | Personal data |
| --- | --- | --- | --- |
| IBAN | ISO 13616 / Mod 97-10 | checksum | critical |
| Legal Entity Identifier (LEI) | ISO 17442 / Mod 97-10 | checksum | none |
| ISIN Security Identifier | ISO 6166 / Luhn | checksum | none |
| Payment Card Number (PAN) | ISO/IEC 7812 / Luhn | checksum | critical |
| Email Address | RFC 5322 | checksum | high |
| US Social Security Number | SSA AAA-GG-SSSS | checksum | critical |
| JSON Web Token (JWT) | RFC 7519 | checksum | critical |
| UUID / GUID | RFC 4122 / 9562 | checksum | low |
| ULID | ULID Crockford Base32 | checksum | low |
| ORCID Researcher Identifier | ISO 27729 / Mod 11-2 | checksum | low |
| URL / URI | RFC 3986 | checksum | none |
| IPv4 Address | RFC 791 | checksum | high |
| IPv6 Address | RFC 4291 | checksum | high |
| MAC Address | IEEE EUI-48 | checksum | low |
| ISO 8601 Timestamp | ISO 8601 / RFC 3339 | checksum | none |
| ISO 8601 Date | ISO 8601 YYYY-MM-DD | checksum | none |
| Date (MM/DD/YYYY) | US month-day-year | checksum | none |
| Date (DD/MM/YYYY) | Day-month-year | checksum | none |
| Date (MM/DD/YY) | US month-day-year, two-digit year | checksum | none |
| Date (DD/MM/YY) | Day-month-year, two-digit year | checksum | none |
| Date (YYYY/MM/DD) | Year-month-day with slashes | checksum | none |
| Timestamp (MM/DD/YYYY hh:mm) | US month-day-year and time | checksum | none |
| Timestamp (DD/MM/YYYY hh:mm) | Day-month-year and time | checksum | none |
| Timestamp (MM/DD/YY hh:mm) | US month-day-year, two-digit year, and time | checksum | none |
| Timestamp (DD/MM/YY hh:mm) | Day-month-year, two-digit year, and time | checksum | none |
| Timestamp (YYYY/MM/DD hh:mm) | Year-month-day with slashes and time | checksum | none |
| Date (YYYYMMDD) | ISO 8601 basic format | checksum | none |
| Timestamp (YYYYMMDDhhmmss) | ISO 8601 basic format, with or without the T | checksum | none |
| Date (Month DD, YYYY) | US month-day-year, month name | checksum | none |
| Date (DD Month YYYY) | Day-month-year, month name | checksum | none |
| Date (DD-Mon-YY) | Day-month-year, month name and two-digit year | checksum | none |
| Timestamp (email and HTTP) | RFC 5322 date-time | checksum | none |
| Timestamp (Unix date) | C asctime and Unix date | checksum | none |
| Timestamp (Month DD, YYYY hh:mm) | US month-day-year, month name, and time | checksum | none |
| Timestamp (DD Month YYYY hh:mm) | Day-month-year, month name, and time | checksum | none |
| Timestamp (DD-Mon-YY hh:mm) | Day-month-year, month name and two-digit year, and time | checksum | none |
| Time of Day | ISO 8601 hh:mm[:ss] | checksum | none |
| IANA Time Zone | IANA tzdb | checksum | none |
| BCP 47 Locale Tag | BCP 47 | checksum | none |
| Vehicle Identification Number (VIN) | ISO 3779 / Mod 11 | checksum | medium |
| Shipping Container Number | ISO 6346 / Mod 11 | checksum | none |
| CAS Registry Number | CAS Mod-10 | checksum | none |
| Canadian Postal Code | Canada Post A1A 1A1 | checksum | quasi |
| UK Postal Code | BS 7666 | checksum | quasi |
| Semantic Version | SemVer 2.0.0 | checksum | none |
| Hex Color Code | CSS #RRGGBB | checksum | none |
| SHA-256 Hex Digest | FIPS 180-4 | checksum | none |
| Phone Number | E.164 / NANP | checksum | high |
| US State / Territory Code | USPS 2-letter | dictionary | low |
| Canadian Province / Territory Code | Canada Post 2-letter | dictionary | low |
| ISO Country Code (Alpha-2) | ISO 3166-1 alpha-2 | dictionary | none |
| ISO Country Code (Alpha-3) | ISO 3166-1 alpha-3 | dictionary | none |
| ISO Currency Code | ISO 4217 | dictionary | none |
| ISO Language Code | ISO 639-1 | dictionary | none |
| US ABA Routing Number | ABA RTN | prior_required | high |
| CUSIP Security Identifier | ANSI X9.6 / Luhn | prior_required | none |
| US National Provider Identifier (NPI) | CMS NPI / Luhn | prior_required | low |
| ICD-10-CM Diagnosis Code | WHO / CMS ICD-10-CM | prior_required | sensitive |
| SWIFT / BIC Code | ISO 9362 | prior_required | none |
| GTIN / UPC / EAN Barcode | GS1 Mod-10 | prior_required | none |
| US ZIP / ZIP+4 Code | USPS ZIP | prior_required | quasi |
| US Employer Identification Number (EIN) | IRS XX-XXXXXXX | prior_required | high |
| SAM.gov Unique Entity ID (UEI) | GSA SAM.gov 12-char | prior_required | none |
| DUNS Number | Dun & Bradstreet 9-digit | prior_required | none |
| Uber H3 Spatial Index | Uber H3 64-bit hex | prior_required | none |
| IMEI Mobile Device Identifier | GSMA / Luhn | prior_required | high |
| Unix Epoch Timestamp | POSIX seconds/ms | prior_required | none |
| Calendar Year | ISO 8601 YYYY | prior_required | none |
| Latitude | ISO 6709 decimal degrees | prior_required | quasi |
| Longitude | ISO 6709 decimal degrees | prior_required | quasi |

Personal-data levels `medium` and above set `is_pii`. Those with a label (IBAN, payment
card, email, SSN, JWT, IP address, phone) are also what `pii_value_kind` reports.

## Adding a type

The rules are in `column_fingerprints/fingerprints.yaml`: a regular expression, a
validator name, header words that count as a hint, and the thresholds. Validators,
check-digit routines and code lists are in `column_fingerprints/core.py`. A rule that
names a validator, list or hook that does not exist fails at import, not at match time,
and so does a regex that would mean something different in XPath; a check a portable
regex cannot express (such as a look-ahead) belongs in a validator.
Add its columns to `tests/data/labelled_columns.yaml`: values it must match, and
look-alikes it must not.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/mypy && .venv/bin/pytest -q
```

The labels in `tests/data/bird_labels.yaml` are checked against the
[BIRD](https://bird-bench.github.io/) databases if you have them. This takes a few
seconds and is skipped otherwise, so it does not run in CI:

```bash
COLUMN_FINGERPRINTS_BIRD_DIR=/path/to/bird/databases .venv/bin/pytest -q
```

Releases: see [docs/RELEASING.md](docs/RELEASING.md).

## Licence

Apache 2.0.
