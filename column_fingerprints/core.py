"""Deterministic column fingerprinting for standardized data types.

Recognises well-known identifiers, codes, and formats from a column's sampled
values (and, where fixed-length codes collide, its header tokens). Declarative
rules (preprocessing, regexes, validator/dictionary/evidence hooks, header
priors, and thresholds) live in ``fingerprints.yaml`` beside this module;
this module holds the deterministic checksum, dictionary, and scoring engine.

Two entry points:

* :func:`pii_value_kind` labels one raw value as personal data (email, SSN,
  Luhn payment card, IBAN, IP address, phone, JWT, ...) or returns ``None``.
  Give it the column's name if there is one: some values are read by it.
  A caller's personal-data screen decides how many such values make a column
  sensitive.
* :func:`fingerprint_column` classifies a whole column at high precision
  (>=95% match plus distinct-count and header-prior gates). Its result names a
  type and standard without repeating any value, so it can describe a column
  whose raw values were withheld as personal data.

Three confidence tiers prevent false positives on fixed-length numbers and
short code lists:

* ``checksum`` (Tier A): mathematical check digits (Luhn, ISO 7064 Mod 97-10,
  ISO 7064 Mod 11-2, ISO 6166 ISIN, ISO 3779 VIN, ISO 6346 container, CAS
  Mod-10) or strict RFC/ISO syntax (UUID, ULID, Email, URL, IPv4/IPv6, MAC,
  ISO 8601, IANA TZ, SemVer, Hex color, BCP 47, CA/UK postal). Dates written
  in digits with the month or the day first are here too, but only when some value
  shows which of the two orders the column uses. A month's name settles that.
  ``20201231`` is one only if nearly every value is a real date.
* ``dictionary`` (Tier B): small closed standards (ISO 3166-1 alpha-2/alpha-3,
  ISO 4217 currency, USPS states, Canadian provinces, ISO 639-1 language).
  Requires >=95% match *and* at least ``min_distinct`` distinct codes that are
  not also everyday words (``IS``, ``TO``, ``ALL``), plus ambiguity suppression
  when two dictionaries tie (for example ``CA``/``DE``/``IN``/``PA`` without a
  header prior). Two distinct codes are enough when a header-name prior matches,
  and one when the header names the type outright (``constant_priors``).
* ``prior_required`` (Tier C): fixed-length codes that collide with ordinary
  IDs or short alphanumeric SKUs (ABA routing, CUSIP, NPI, ICD-10-CM, SWIFT/BIC,
  GS1 GTIN, 5-digit US ZIP, EIN, SAM.gov UEI, DUNS, H3, IMEI, Unix epoch), and
  plain numbers that only a name explains (years, latitude, longitude).
  Requires a matching header-name token or unambiguous format evidence (such as
  ZIP+4 ``78701-1234``, hyphenated EIN, or trailing H3 resolution padding).

Null markers such as ``N/A`` are left out of the match rate and counted on the
match. When the header names the type, a code damaged by being stored as a
number (``10001.0``, or a ZIP that lost its leading zero) is recognised too, and
counted, because the stored value does not fit the rule's own ``regex``.
"""

from __future__ import annotations

import importlib.resources as _resources
import ipaddress
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from functools import lru_cache
from typing import Any, Literal
from zoneinfo import available_timezones

import yaml  # type: ignore[import-untyped,unused-ignore]

Tier = Literal["checksum", "dictionary", "prior_required"]
PiiLevel = Literal["none", "low", "quasi", "medium", "high", "sensitive", "critical"]

_VALID_TIERS: frozenset[str] = frozenset({"checksum", "dictionary", "prior_required"})
_VALID_PII_LEVELS: frozenset[str] = frozenset(
    {"none", "low", "quasi", "medium", "high", "sensitive", "critical"}
)
_PII_WITHHOLD_LEVELS: frozenset[str] = frozenset({"medium", "high", "sensitive", "critical"})
_VALID_PREPROCESS_OPS: frozenset[str] = frozenset(
    {"trim", "uppercase", "lowercase", "strip_spaces_hyphens", "strip_url_prefix"}
)

_DATA_PACKAGE = "column_fingerprints"
_REGISTRY_FILENAME = "fingerprints.yaml"

_WORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z0-9]+|[A-Z]+|[0-9]+")


def header_tokens(name: str) -> list[str]:
    """Split a column or table identifier into lower-case word tokens."""
    words: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]+", name or ""):
        if part:
            words.extend(w.lower() for w in _WORD_RE.findall(part))
    return words


# ---------------------------------------------------------------------------
# Compact standard dictionaries
# ---------------------------------------------------------------------------


def _code_set(codes: str) -> frozenset[str]:
    """Parse a space-delimited code catalog into a frozenset."""
    return frozenset(codes.split())


# Official ISO 3166-1 alpha-2 codes (249 assigned entries).
ISO_3166_ALPHA2: frozenset[str] = _code_set(
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI "
    "BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN "
    "CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK "
    "FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM "
    "HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN "
    "KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK "
    "ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP "
    "NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW "
    "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF "
    "TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI "
    "VN VU WF WS YE YT ZA ZM ZW"
)

# Official ISO 3166-1 alpha-3 codes (249 assigned entries).
ISO_3166_ALPHA3: frozenset[str] = _code_set(
    "ABW AFG AGO AIA ALA ALB AND ARE ARG ARM ASM ATA ATF ATG AUS AUT AZE BDI "
    "BEL BEN BES BFA BGD BGR BHR BHS BIH BLM BLR BLZ BMU BOL BRA BRB BRN BTN "
    "BVT BWA CAF CAN CCK CHE CHL CHN CIV CMR COD COG COK COL COM CPV CRI CUB "
    "CUW CXR CYM CYP CZE DEU DJI DMA DNK DOM DZA ECU EGY ERI ESH ESP EST ETH "
    "FIN FJI FLK FRA FRO FSM GAB GBR GEO GGY GHA GIB GIN GLP GMB GNB GNQ GRC "
    "GRD GRL GTM GUF GUM GUY HKG HMD HND HRV HTI HUN IDN IMN IND IOT IRL IRN "
    "IRQ ISL ISR ITA JAM JEY JOR JPN KAZ KEN KGZ KHM KIR KNA KOR KWT LAO LBN "
    "LBR LBY LCA LIE LKA LSO LTU LUX LVA MAC MAF MAR MCO MDA MDG MDV MEX MHL "
    "MKD MLI MLT MMR MNE MNG MNP MOZ MRT MSR MTQ MUS MWI MYS MYT NAM NCL NER "
    "NFK NGA NIC NIU NLD NOR NPL NRU NZL OMN PAK PAN PCN PER PHL PLW PNG POL "
    "PRI PRK PRT PRY PSE PYF QAT REU ROU RUS RWA SAU SDN SEN SGP SGS SHN SJM "
    "SLB SLE SLV SMR SOM SPM SRB SSD STP SUR SVK SVN SWE SWZ SXM SYC SYR TCA "
    "TCD TGO THA TJK TKL TKM TLS TON TTO TUN TUR TUV TWN TZA UGA UKR UMI URY "
    "USA UZB VAT VCT VEN VGB VIR VNM VUT WLF WSM YEM ZAF ZMB ZWE"
)

# Active ISO 4217 three-letter currency codes.
ISO_4217_CURRENCY: frozenset[str] = _code_set(
    "AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND "
    "BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CLF CLP CNY COP COU "
    "CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP "
    "GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES "
    "KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD "
    "MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD OMR "
    "PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD "
    "SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS "
    "UAH UGX USD USN UYI UYU UYW UZS VED VES VND VUV WST XAF XAG XAU XBA XBB "
    "XBC XBD XCD XCG XDR XOF XPD XPF XPT XSU XTS XUA XXX YER ZAR ZMW ZWG"
)

# USPS 50 states + DC + territories.
USPS_STATE_CODES: frozenset[str] = _code_set(
    "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS "
    "MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV "
    "WI WY DC AS GU MP PR VI"
)

# Canadian provinces and territories (Canada Post).
CA_PROVINCE_CODES: frozenset[str] = _code_set("AB BC MB NB NL NS NT NU ON PE QC SK YT")

# ISO 639-1 two-letter language codes.
ISO_639_1_LANG: frozenset[str] = _code_set(
    "aa ab ae af ak am an ar as av ay az ba be bg bi bm bn bo br bs ca ce ch "
    "co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy "
    "ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it "
    "iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo "
    "lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny "
    "oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl "
    "sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty "
    "ug uk ur uz ve vi vo wa wo xh yi yo za zh zu"
)

# Valid IRS two-digit EIN campus/online prefixes.
_EIN_VALID_PREFIXES: frozenset[str] = _code_set(
    "01 02 03 04 05 06 10 11 12 13 14 15 16 20 21 22 23 24 25 26 27 30 31 32 "
    "33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 50 51 52 53 54 55 56 57 "
    "58 59 60 61 62 63 64 65 66 67 68 71 72 73 74 75 76 77 80 81 82 83 84 85 "
    "86 87 88 90 91 92 93 94 95 98 99"
)

# Valid US Federal Reserve ABA routing number two-digit prefixes.
_ABA_VALID_PREFIXES: frozenset[str] = frozenset(
    {f"{n:02d}" for n in (*range(0, 13), *range(21, 33), *range(61, 73), 80)}
)

# Valid ISO 6166 ISIN prefixes: ISO 3166-1 alpha-2 plus XS (Euroclear/Clearstream).
_ISIN_PREFIXES: frozenset[str] = ISO_3166_ALPHA2 | frozenset({"XS"})


@lru_cache(maxsize=1)
def _iana_timezones() -> frozenset[str]:
    """Canonical ``Area/Location`` IANA time zones (plus ``UTC``)."""
    return frozenset(tz for tz in available_timezones() if "/" in tz or tz == "UTC")


DICTIONARIES: dict[str, frozenset[str]] = {
    "iso3166_alpha2": ISO_3166_ALPHA2,
    "iso3166_alpha3": ISO_3166_ALPHA3,
    "iso4217_currency": ISO_4217_CURRENCY,
    "usps_states": USPS_STATE_CODES,
    "ca_provinces": CA_PROVINCE_CODES,
    "iso639_1_lang": ISO_639_1_LANG,
    "irs_ein_prefix2": _EIN_VALID_PREFIXES,
    "iana_timezone": _iana_timezones(),
}


# ---------------------------------------------------------------------------
# Mathematical checksums and per-value validators
# ---------------------------------------------------------------------------


def luhn_ok(digits: str) -> bool:
    """ISO/IEC 7812 Luhn (Mod-10) check digit verification."""
    if not digits or not digits.isdigit():
        return False
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mod97_ok(alnum: str) -> bool:
    """ISO 7064 Mod 97-10 verification on an uppercase alphanumeric string."""
    if not alnum or not alnum.isalnum():
        return False
    rem = 0
    for ch in alnum.upper():
        if ch.isdigit():
            rem = (rem * 10 + (ord(ch) - 48)) % 97
        else:
            val = ord(ch) - 55  # A=10 .. Z=35
            rem = (rem * 100 + val) % 97
    return rem == 1


# Major payment-card IIN/BIN issuer prefixes + exact valid lengths:
# Visa (13/16/19), Mastercard (16), Amex (15), Discover (16), Diners (14), JCB (16-19).
_CARD_IIN_RE = re.compile(
    r"^(?:"
    r"4\d{12}(?:\d{3})?(?:\d{3})?"
    r"|5[1-5]\d{14}"
    r"|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}"
    r"|3[47]\d{13}"
    r"|6(?:011|5\d{2}|4[4-9]\d)\d{12}"
    r"|3(?:0[0-5]|[68]\d)\d{11}"
    r"|35(?:2[89]|[3-8]\d)\d{12,15}"
    r")$"
)
_CARD_RAW_RE = re.compile(r"^(?:\d[ -]?){13,19}$")
_IBAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")
_LEI_RE = re.compile(r"^[A-Z0-9]{18}\d{2}$")
_SSN_RE = re.compile(r"^(\d{3})-(\d{2})-(\d{4})$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,20}$")
# What makes a phone number recognisable with no column name to go by: a country
# code, an area code in parentheses, or a full North American 3-3-4 number.
_PHONE_AREA_CODE_RE = re.compile(r"\([0-9]{1,5}\)")
_PHONE_NANP_RE = re.compile(r"^(?:1[ -])?[2-9][0-9]{2}[ .-][2-9][0-9]{2}[ .-][0-9]{4}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?$"
)
_CLOCK_TIME_RE = re.compile(
    r"^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?$"
)
_NUMERIC_DATE_RE = re.compile(r"^([0-9]{1,2})([/.-])([0-9]{1,2})\2([0-9]{4})$")
_SHORT_DATE_RE = re.compile(r"^([0-9]{1,2})([/.-])([0-9]{1,2})\2([0-9]{2})$")
_YEAR_FIRST_DATE_RE = re.compile(r"^([0-9]{4})/([0-9]{1,2})/([0-9]{1,2})$")
# A 24-hour or an AM/PM time after a date, as spreadsheets and JavaScript write it.
_COMPACT_DATE_RE = re.compile(r"^([0-9]{4})([0-9]{2})([0-9]{2})")
_COMPACT_CLOCK_RE = re.compile(r"^[0-9]{8}([0-9]{4}|[0-9]{6})$")
_TIME_AFTER_DATE_RE = re.compile(
    r"^([^ ,]+),? (?:"
    r"(?:[01]?[0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9](?:\.[0-9]{1,9})?)?"
    r"|(?:0?[1-9]|1[0-2]):[0-5][0-9](?::[0-5][0-9](?:\.[0-9]{1,9})?)? ?[AaPp][Mm])$"
)
# The date in a value whose regex has matched, in upper case: ``28-MAY-15``,
# ``AUG 14TH, 2020``, or ``JAN 01 00:00:00 EST 2013`` as Unix writes it.
_MONTHS = "JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC"
_DAY_THEN_MONTH_RE = re.compile(
    rf"([0-9]{{1,2}})(?:ST|ND|RD|TH)?[ /-]?({_MONTHS})[A-Z]*\.?,?[ /-]?"
    r"([0-9]{4}|[0-9]{2})(?![0-9])"
)
_MONTH_THEN_DAY_RE = re.compile(
    rf"({_MONTHS})[A-Z]*\.? +([0-9]{{1,2}})(?:ST|ND|RD|TH)?,? ?"
    r"(?:[0-9]{2}:[0-9]{2}:[0-9]{2} (?:[^ ]+ )?)?([0-9]{4})(?![0-9])"
)
_WEEKDAYS = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")
_WEEKDAY_RE = re.compile(rf"^({'|'.join(_WEEKDAYS)})")
_FRACTION_RE = re.compile(r"\.[0-9]*[1-9]")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_US_ZIP_PLUS4_RE = re.compile(r"^\d{5}-\d{4}$")
_EIN_HYPHEN_RE = re.compile(r"^(\d{2})-(\d{7})$")
_DUNS_RE = re.compile(r"^(?:\d{9}|\d{2}-\d{3}-\d{4})$")
_CAS_RN_RE = re.compile(r"^\d{2,7}-\d{2}-\d$")
_BCP47_RE = re.compile(r"^([a-z]{2})(?:-[A-Z][a-z]{3})?-([A-Z]{2})$")
_DATE_OR_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}|^\d{1,2}:\d{2}(:\d{2})?$")
_PLAIN_NUMBER_RE = re.compile(r"^-?\d+(\.\d+)?$")
_ORCID_URL_RE = re.compile(r"^https?://orcid\.org/", re.IGNORECASE)
_ORCID_HYPHEN_RE = re.compile(r"^\d{4}-\d{4}-\d{4}-\d{3}[0-9X]$")
_CUSIP_RE = re.compile(r"^[0-9A-Z*@#]{8}\d$")
_ISIN_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{9}\d$")
_BIC_CONTAINER_RE = re.compile(r"^[A-Z]{3}[UJZ]\d{7}$")
_H3_TRAILING_F_RE = re.compile(r"^8[0-9a-f]{12}ff$")

# Unix epoch bounds: 1990-01-01 .. 2050-01-01 (seconds and milliseconds).
_EPOCH_SEC_MIN, _EPOCH_SEC_MAX = 631_152_000, 2_524_608_000
_EPOCH_MS_MIN, _EPOCH_MS_MAX = _EPOCH_SEC_MIN * 1000, _EPOCH_SEC_MAX * 1000

_CUSIP_SPECIAL: dict[str, int] = {"*": 36, "@": 37, "#": 38}
_VIN_MAP: dict[str, int] = {
    **{str(i): i for i in range(10)},
    "A": 1,
    "B": 2,
    "C": 3,
    "D": 4,
    "E": 5,
    "F": 6,
    "G": 7,
    "H": 8,
    "J": 1,
    "K": 2,
    "L": 3,
    "M": 4,
    "N": 5,
    "P": 7,
    "R": 9,
    "S": 2,
    "T": 3,
    "U": 4,
    "V": 5,
    "W": 6,
    "X": 7,
    "Y": 8,
    "Z": 9,
}
_VIN_WEIGHTS: tuple[int, ...] = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)


def is_ssn(v: str) -> bool:
    """Validate a hyphenated US SSN against SSA area/group/serial exclusions."""
    m = _SSN_RE.match(v)
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return area not in (0, 666) and area < 900 and group != 0 and serial != 0


def is_payment_card(v: str) -> bool:
    """Validate a payment-card PAN (major IIN/BIN prefix + length + Luhn)."""
    if not _CARD_RAW_RE.match(v):
        return False
    compact = re.sub(r"[ -]", "", v)
    return bool(_CARD_IIN_RE.match(compact) and luhn_ok(compact))


def is_iban(v: str) -> bool:
    """Validate an ISO 13616 IBAN (country prefix + Mod 97-10)."""
    compact = re.sub(r"[\s-]", "", v).upper()
    if not _IBAN_RE.match(compact) or compact.isdigit():
        return False
    if compact[:2] not in ISO_3166_ALPHA2:
        return False
    return mod97_ok(compact[4:] + compact[:4])


def is_lei(v: str) -> bool:
    """Validate an ISO 17442 Legal Entity Identifier (Mod 97-10)."""
    s = v.strip().upper()
    if not _LEI_RE.match(s) or s.isdigit():
        return False
    return mod97_ok(s)


def is_aba_routing(v: str) -> bool:
    """Validate a 9-digit US ABA Routing Transit Number (prefix + 3-7-1 Mod-10)."""
    if len(v) != 9 or not v.isdigit() or v == "000000000":
        return False
    if v[:2] not in _ABA_VALID_PREFIXES:
        return False
    d = [int(c) for c in v]
    total = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return total % 10 == 0


def is_npi(v: str) -> bool:
    """US National Provider Identifier: 10 digits starting with 1 or 2, Luhn('80840' + npi)."""
    return len(v) == 10 and v.isdigit() and v[0] in ("1", "2") and luhn_ok("80840" + v)


def is_cusip(v: str) -> bool:
    """ANSI X9.6 9-character CUSIP modified Luhn check."""
    s = v.strip().upper()
    if not _CUSIP_RE.match(s):
        return False
    total = 0
    for i, c in enumerate(s[:8]):
        if c.isdigit():
            val = int(c)
        elif c.isalpha():
            val = ord(c) - 55
        else:
            val = _CUSIP_SPECIAL.get(c, -1)
        if val < 0:
            return False
        if i % 2 == 1:
            val *= 2
        total += (val // 10) + (val % 10)
    return (10 - (total % 10)) % 10 == int(s[8])


def is_isin(v: str) -> bool:
    """ISO 6166 12-character ISIN (ISO 3166-1 alpha-2 / XS prefix + expanded Luhn)."""
    s = v.strip().upper()
    if not _ISIN_RE.match(s) or s[:2] not in _ISIN_PREFIXES:
        return False
    expanded = "".join(str(ord(c) - 55) if c.isalpha() else c for c in s)
    return luhn_ok(expanded)


def is_gtin(v: str) -> bool:
    """GS1 Mod-10 check digit for GTIN-8, UPC-A (12), EAN-13, ITF-14, SSCC-18."""
    code = re.sub(r"[\s-]", "", v.strip())
    if len(code) not in (8, 12, 13, 14, 18) or not code.isdigit() or not code.strip("0"):
        return False
    total = sum(int(d) * (1 if i % 2 == 0 else 3) for i, d in enumerate(reversed(code)))
    return total % 10 == 0


def is_vin(v: str) -> bool:
    """ISO 3779 17-character VIN with strict 9th-position Mod-11 check digit."""
    s = v.strip().upper()
    if len(s) != 17 or any(c not in _VIN_MAP for c in s):
        return False
    if not (any(c.isalpha() for c in s) and any(c.isdigit() for c in s)):
        return False
    rem = sum(_VIN_MAP[c] * w for c, w in zip(s, _VIN_WEIGHTS, strict=True)) % 11
    expected = "X" if rem == 10 else str(rem)
    return s[8] == expected


def is_bic_container(v: str) -> bool:
    """ISO 6346 11-character shipping container check digit (powers of 2 Mod-11)."""
    s = re.sub(r"[\s-]", "", v.strip().upper())
    if not _BIC_CONTAINER_RE.match(s):
        return False

    def _val(c: str) -> int:
        if c.isdigit():
            return int(c)
        raw = ord(c) - 55  # A=10 .. Z=35; skip multiples of 11 (11, 22, 33)
        return raw + (raw - 1) // 10

    rem = sum(_val(s[i]) * (1 << i) for i in range(10)) % 11
    return (0 if rem == 10 else rem) == int(s[10])


def _iso7064_mod11_2_ok(digits: str) -> bool:
    """ISO/IEC 7064 Mod 11-2 verification on a 16-character ORCID/ISNI payload."""
    if len(digits) != 16 or not digits[:15].isdigit() or digits[15] not in "0123456789X":
        return False
    total = 0
    for c in digits[:-1]:
        total = (total + int(c)) * 2
    rem = total % 11
    result = (12 - rem) % 11
    expected = "X" if result == 10 else str(result)
    return digits[-1] == expected


def is_orcid(v: str) -> bool:
    """Validate a hyphenated ORCID (with optional ``https://orcid.org/`` prefix)."""
    s = _ORCID_URL_RE.sub("", v.strip()).upper()
    if not _ORCID_HYPHEN_RE.match(s):
        return False
    return _iso7064_mod11_2_ok(s.replace("-", ""))


def is_cas_rn(v: str) -> bool:
    """Validate a Chemical Abstracts Service (CAS) Registry Number check digit."""
    s = v.strip()
    if not _CAS_RN_RE.match(s):
        return False
    digits = s.replace("-", "")
    check = sum(int(d) * (i + 1) for i, d in enumerate(reversed(digits[:-1]))) % 10
    return check == int(digits[-1])


def is_imei(v: str) -> bool:
    """Validate a 15-digit GSMA IMEI mobile device identifier (Luhn)."""
    compact = re.sub(r"[\s-]", "", v.strip())
    return len(compact) == 15 and compact.isdigit() and luhn_ok(compact)


def is_ipv4(v: str) -> bool:
    return bool(_IPV4_RE.match(v) and all(0 <= int(p) <= 255 for p in v.split(".")))


def is_ipv6(v: str) -> bool:
    if ":" not in v or len(v) > 39:
        return False
    try:
        ipaddress.IPv6Address(v)
        return True
    except ValueError:
        return False


def is_phone(v: str) -> bool:
    """Digits punctuated like a phone number, in a column known to hold them.

    Loose on purpose: ``555-0100`` passes, and so does the year range
    ``2014-2015``. Use :func:`is_full_phone` when nothing says it is a phone.
    """
    if _DATE_OR_TIME_RE.match(v) or _PLAIN_NUMBER_RE.match(v):
        return False
    if is_mdy_date(v) or is_dmy_date(v):
        return False
    # Exclude structured hyphenated codes that otherwise look like 7-9 digit phones:
    # ZIP+4 (5-4), EIN (2-7), SSN-shaped (3-2-4), hyphenated DUNS (2-3-4), CAS RN.
    if (
        _US_ZIP_PLUS4_RE.match(v)
        or _EIN_HYPHEN_RE.match(v)
        or _SSN_RE.match(v)
        or _DUNS_RE.match(v)
        or _CAS_RN_RE.match(v)
    ):
        return False
    digits = sum(ch.isdigit() for ch in v)
    return bool(_PHONE_RE.match(v) and 7 <= digits <= 15 and any(ch in v for ch in " +()-"))


def is_full_phone(v: str) -> bool:
    """A phone number recognisable on its own, without a column name.

    Needs a leading ``+`` and at least 8 digits, an area code in parentheses, or
    a full 3-3-4 number. Part numbers (``123-4567``), ranges (``2014-2015``) and
    grouped amounts (``1 234 567``) have none of these.
    """
    if not is_phone(v):
        return False
    if v.startswith("+"):
        return sum(ch.isdigit() for ch in v) >= 8
    return bool(_PHONE_AREA_CODE_RE.search(v) or _PHONE_NANP_RE.match(v))


def is_iana_timezone(v: str) -> bool:
    return v in _iana_timezones()


def is_iso_date(v: str) -> bool:
    if not _ISO_DATE_RE.match(v):
        return False
    try:
        date.fromisoformat(v)
        return True
    except ValueError:
        return False


def is_iso_timestamp(v: str) -> bool:
    if not _ISO_TS_RE.match(v):
        return False
    try:
        datetime.fromisoformat(v[:-1] + "+00:00" if v.endswith("Z") else v)
        return True
    except ValueError:
        return False


def is_clock_time(v: str) -> bool:
    """A time of day with its seconds, recognisable without a column name.

    ``09:41`` alone could be a score or a length in minutes and seconds.
    """
    return bool(_CLOCK_TIME_RE.match(v))


def _is_calendar_date(year: int, month: int, day: int) -> bool:
    # 1753 is SQL Server's earliest date and 9999 the usual "no end date". Outside
    # that, a dotted value is more likely a version number (``4.7.3056``).
    if not (1700 <= year <= 2099 or year == 9999):
        return False
    try:
        date(year, month, day)
        return True
    except ValueError:
        return False


def _is_numeric_date(v: str, *, month_first: bool, short_year: bool = False) -> bool:
    m = (_SHORT_DATE_RE if short_year else _NUMERIC_DATE_RE).match(v)
    if not m or (month_first and m.group(2) == "."):
        return False
    first, second, year = int(m.group(1)), int(m.group(3)), int(m.group(4))
    month, day = (first, second) if month_first else (second, first)
    return _is_calendar_date(2000 + year if short_year else year, month, day)


def _date_before_time(v: str) -> str | None:
    """The date in ``12/31/2020 2:30 PM``, or ``None`` if no time follows one."""
    m = _TIME_AFTER_DATE_RE.match(v)
    return m.group(1) if m else None


def is_mdy_date(v: str) -> bool:
    """A real date written month first: ``12/31/2020`` or ``12-31-2020``."""
    return _is_numeric_date(v, month_first=True)


def is_dmy_date(v: str) -> bool:
    """A real date written day first: ``31/12/2020``, ``31-12-2020`` or ``31.12.2020``."""
    return _is_numeric_date(v, month_first=False)


def is_mdy_short_date(v: str) -> bool:
    """A month-first date with a two-digit year: ``12/31/20`` or ``12-31-20``."""
    return _is_numeric_date(v, month_first=True, short_year=True)


def is_dmy_short_date(v: str) -> bool:
    """A day-first date with a two-digit year: ``31/12/20``, ``31-12-20`` or ``31.12.20``."""
    return _is_numeric_date(v, month_first=False, short_year=True)


def is_ymd_date(v: str) -> bool:
    """A real date written ``2020/12/31``. With hyphens it is an ISO 8601 date."""
    m = _YEAR_FIRST_DATE_RE.match(v)
    return m is not None and _is_calendar_date(*(int(part) for part in m.groups()))


def is_compact_date(v: str) -> bool:
    """A real date written ``20201231``, whatever follows it."""
    m = _COMPACT_DATE_RE.match(v)
    return m is not None and _is_calendar_date(*(int(part) for part in m.groups()))


def is_marked_compact_timestamp(v: str) -> bool:
    """``20201231T143000`` or ``20201231 14:30``, which show that a time follows.

    ``202012311430`` does not: a date and a counter make an order number.
    """
    return ("T" in v or ":" in v) and is_compact_date(v)


def is_mdy_timestamp(v: str) -> bool:
    """A month-first date and a time: ``12/31/2020 14:30`` or ``12/31/2020 2:30 PM``."""
    day = _date_before_time(v)
    return day is not None and is_mdy_date(day)


def is_dmy_timestamp(v: str) -> bool:
    """A day-first date and a time: ``31/12/2020 14:30`` or ``31.12.2020 14:30``."""
    day = _date_before_time(v)
    return day is not None and is_dmy_date(day)


def is_mdy_short_timestamp(v: str) -> bool:
    """A month-first date with a two-digit year, and a time: ``12/31/20 14:30``."""
    day = _date_before_time(v)
    return day is not None and is_mdy_short_date(day)


def is_dmy_short_timestamp(v: str) -> bool:
    """A day-first date with a two-digit year, and a time: ``31/12/20 14:30``."""
    day = _date_before_time(v)
    return day is not None and is_dmy_short_date(day)


def is_ymd_timestamp(v: str) -> bool:
    """A date written ``2020/12/31`` and a time."""
    day = _date_before_time(v)
    return day is not None and is_ymd_date(day)


def is_text_date(v: str) -> bool:
    """A real date with an English month name, in upper case, whatever follows it.

    A weekday, if there is one, must be the date's own.
    """
    if m := _DAY_THEN_MONTH_RE.search(v):
        day, month_name, year = m.groups()
    elif m := _MONTH_THEN_DAY_RE.search(v):
        month_name, day, year = m.groups()
    else:
        return False
    y, month = int(year), _MONTHS.split("|").index(month_name) + 1
    if not _is_calendar_date(2000 + y if len(year) == 2 else y, month, int(day)):
        return False
    weekday = _WEEKDAY_RE.match(v)
    return weekday is None or weekday.group(1) == _WEEKDAYS[date(y, month, int(day)).weekday()]


def is_sha256(v: str) -> bool:
    return bool(_SHA256_RE.match(v)) and any(c.isdigit() for c in v) and any(c.isalpha() for c in v)


_NINE_DIGIT_RUN_RE = re.compile(r"[0-9]{9}")


def is_sam_uei(v: str) -> bool:
    """No run of nine digits after the first character, so a DUNS number is never a UEI."""
    return _NINE_DIGIT_RUN_RE.search(v[1:]) is None


def is_bcp47_locale(v: str) -> bool:
    m = _BCP47_RE.match(v)
    return bool(m and m.group(1) in ISO_639_1_LANG and m.group(2) in ISO_3166_ALPHA2)


def is_unix_epoch(v: str) -> bool:
    if not v.isdigit() or len(v) not in (10, 13):
        return False
    n = int(v)
    if len(v) == 10:
        return _EPOCH_SEC_MIN <= n <= _EPOCH_SEC_MAX
    return _EPOCH_MS_MIN <= n <= _EPOCH_MS_MAX


# ---------------------------------------------------------------------------
# Column-level evidence hooks (satisfy prior_required specs on cryptic names)
# ---------------------------------------------------------------------------


def _has_zip_format_evidence(values: list[str]) -> bool:
    """ZIP+4 in at least a tenth of the values, and in two different ones.

    A leading zero is no evidence: zero-padded five-digit ids are common.
    """
    plus4 = [v for v in values if _US_ZIP_PLUS4_RE.match(v)]
    return len(plus4) * 10 >= len(values) and len(set(plus4)) >= 2


def _has_ein_hyphen_evidence(values: list[str]) -> bool:
    """Hyphenated ``XX-XXXXXXX`` EIN format."""
    return all(_EIN_HYPHEN_RE.match(v) is not None for v in values)


def _has_h3_trailing_f_evidence(values: list[str]) -> bool:
    """Low/medium-resolution H3 cells (res 0..12) always end in ``ff`` padding."""
    return all(_H3_TRAILING_F_RE.match(v.lower()) is not None for v in values)


# ---------------------------------------------------------------------------
# Column-level checks (every match of the rule must pass them, header or not)
# ---------------------------------------------------------------------------


def _date_order_shown(
    values: list[str], this: Callable[[str], bool], other: Callable[[str], bool]
) -> bool:
    """Whether the values settle the order: ``03/04/2020`` is a date either way.

    At least one must be a date only in this order, and at most one in twenty of
    those that settle it may say the opposite.
    """
    ours = theirs = 0
    for v in values:
        fits, fits_other = this(v), other(v)
        ours += fits and not fits_other
        theirs += fits_other and not fits
    return ours > 0 and theirs * 20 <= ours + theirs


def _without_times(values: list[str]) -> list[str]:
    return [_date_before_time(v) or v for v in values]


def _month_comes_first(values: list[str]) -> bool:
    values = _without_times(values)
    return _date_order_shown(values, is_mdy_date, is_dmy_date)


def _day_comes_first(values: list[str]) -> bool:
    values = _without_times(values)
    return _date_order_shown(values, is_dmy_date, is_mdy_date)


def _month_comes_first_short(values: list[str]) -> bool:
    values = _without_times(values)
    return _date_order_shown(values, is_mdy_short_date, is_dmy_short_date)


def _day_comes_first_short(values: list[str]) -> bool:
    """Day before month, and a year that is last rather than first.

    ``16/08/14`` is also 14 August 2016. A last part no day can have (``00``, or
    above 31) settles it; otherwise the days must take more values than the years.
    """
    values = _without_times(values)
    if not _date_order_shown(values, is_dmy_short_date, is_mdy_short_date):
        return False
    parts = [m.group(1, 4) for v in values if (m := _SHORT_DATE_RE.match(v))]
    if any(not 1 <= int(last) <= 31 for _, last in parts):
        return True
    return len({int(first) for first, _ in parts}) > len({last for _, last in parts})


def _not_all_in_the_first_hour(values: list[str]) -> bool:
    """Lengths written ``00:03:45`` fit a time of day, but all have zero hours."""
    return any(":" in v and not v.startswith("00:") for v in values)


def _not_a_daily_counter(values: list[str]) -> bool:
    """``202012310001`` and ``202012310002`` are a date and a counter, not 00:01 and 00:02."""
    clocks = {m.group(1) for v in values if (m := _COMPACT_CLOCK_RE.match(v))}
    return not clocks & {"0001", "000001"} or any(not c.startswith("00") for c in clocks)


def _often_fractional(values: list[str]) -> bool:
    """Coordinates have decimals; ``long`` and ``lat`` name many whole numbers too.

    A quarter is enough: on a grid in steps of 2.5 degrees half are whole.
    """
    return 4 * sum(_FRACTION_RE.search(v) is not None for v in values) >= len(values)


#: Checks on a column's values as a whole. Unlike evidence, which can stand in for
#: a header, a rule that names one never matches without it.
COLUMN_CHECK_HOOKS: dict[str, Callable[[list[str]], bool]] = {
    "month_comes_first": _month_comes_first,
    "day_comes_first": _day_comes_first,
    "month_comes_first_short": _month_comes_first_short,
    "day_comes_first_short": _day_comes_first_short,
    "not_all_in_the_first_hour": _not_all_in_the_first_hour,
    "not_a_daily_counter": _not_a_daily_counter,
    "often_fractional": _often_fractional,
}


CHECKSUM_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "luhn": luhn_ok,
    "payment_card": is_payment_card,
    "iban_mod97": is_iban,
    "lei_mod97": is_lei,
    "aba_rtn": is_aba_routing,
    "npi_luhn": is_npi,
    "cusip_luhn": is_cusip,
    "isin_luhn": is_isin,
    "gs1_mod10": is_gtin,
    "vin_mod11": is_vin,
    "iso6346_mod11": is_bic_container,
    "iso7064_mod11_2": lambda s: _iso7064_mod11_2_ok(s.replace("-", "")),
    "cas_mod10": is_cas_rn,
}

CUSTOM_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "ssn": is_ssn,
    "ipv4": is_ipv4,
    "ipv6": is_ipv6,
    "phone": is_phone,
    "full_phone": is_full_phone,
    "iso_date": is_iso_date,
    "iso_timestamp": is_iso_timestamp,
    "clock_time": is_clock_time,
    "mdy_date": is_mdy_date,
    "dmy_date": is_dmy_date,
    "mdy_short_date": is_mdy_short_date,
    "dmy_short_date": is_dmy_short_date,
    # Without a header, 5.3.20 is a version and 12-31-20 a part number.
    "mdy_short_date_slashes": lambda v: "/" in v and is_mdy_short_date(v),
    "dmy_short_date_slashes": lambda v: "/" in v and is_dmy_short_date(v),
    "ymd_date": is_ymd_date,
    "mdy_timestamp": is_mdy_timestamp,
    "dmy_timestamp": is_dmy_timestamp,
    "mdy_short_timestamp": is_mdy_short_timestamp,
    "dmy_short_timestamp": is_dmy_short_timestamp,
    "ymd_timestamp": is_ymd_timestamp,
    "compact_date": is_compact_date,
    "marked_compact_timestamp": is_marked_compact_timestamp,
    "text_date": is_text_date,
    "iana_timezone": is_iana_timezone,
    "bcp47_locale": is_bcp47_locale,
    "sha256": is_sha256,
    "unix_epoch": is_unix_epoch,
    "sam_uei": is_sam_uei,
}

COLUMN_EVIDENCE_HOOKS: dict[str, Callable[[list[str]], bool]] = {
    "us_zip_format": _has_zip_format_evidence,
    "us_ein_hyphen": _has_ein_hyphen_evidence,
    "h3_trailing_f": _has_h3_trailing_f_evidence,
}


# ---------------------------------------------------------------------------
# Null markers, everyday words, and codes damaged by being stored as numbers
# ---------------------------------------------------------------------------

#: Text that stands for a missing value, in lower case. A value is only treated
#: as missing by a rule that rejects it, so ``NA`` still counts as Namibia in a
#: country column.
PLACEHOLDERS: frozenset[str] = frozenset(
    {
        *("-", "--", "---", "\u2013", "\u2014", "?", "??", "."),
        *("n/a", "#n/a", "n.a.", "na", "<na>"),
        *("null", "(null)", "<null>", "\\n", "none", "nil", "nan", "nat", "undefined"),
        *("unknown", "unk", "missing", "not available", "not applicable", "not provided", "tbd"),
    }
)

# Codes that are also everyday words, in lower case. On their own they are no
# sign of a code list: IS, TO, NO and IT are language codes and also just words.
_EVERYDAY_WORDS: frozenset[str] = _code_set(
    "am an as at be by do he hi id in is it me my no oh ok on or so to us "
    "all and are can cop cup dom fin gel gum guy jam mac mad mop pan pen per rub ton top try vat"
)
# Codes that mean something else even under a clear header, when they are the only
# value: a *state* that is always OK is a status, a *currency* of ALL is every one.
_NOT_A_CONSTANT_CODE: frozenset[str] = frozenset({"ok", "all"})

_INTEGRAL_FLOAT_RE = re.compile(r"^([0-9]+)\.0$")
_SHORT_ZIP_RE = re.compile(r"^[1-9][0-9]{2,3}$")
_FIVE_DIGITS_RE = re.compile(r"^[0-9]{5}$")


def _zip_lost_zeros(tokens: Sequence[str], counts: Mapping[str, int]) -> dict[str, str]:
    """ZIP codes stored as numbers, so ``02138`` became ``2138``, and what they were.

    Only for a column named *zip*, since four digits are a whole postcode in
    several countries. Most values must still have five digits, and none may start
    with zero: a column that has kept some leading zeros has not lost any.
    """
    if not any("zip" in t for t in tokens):
        return {}
    five = {v: n for v, n in counts.items() if _FIVE_DIGITS_RE.match(v)}
    if any(v.startswith("0") for v in five) or 2 * sum(five.values()) <= sum(counts.values()):
        return {}
    return {v: v.zfill(5) for v in counts if _SHORT_ZIP_RE.match(v)}


#: Hooks that undo number damage in a column whose header names the type. Given
#: the header's words and each distinct value's count, they map a damaged value
#: to what it was.
COLUMN_REPAIR_HOOKS: dict[str, Callable[[Sequence[str], Mapping[str, int]], dict[str, str]]] = {
    "us_zip_lost_zeros": _zip_lost_zeros,
}


# ---------------------------------------------------------------------------
# Declarative YAML loader & compiled spec registry
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FingerprintSpec:
    """Compiled specification for one standardized column type."""

    spec_id: str
    label: str
    standard: str
    tier: Tier
    validator: Callable[[str], bool]
    domain: str = "general"
    pii_level: PiiLevel = "none"
    is_pii: bool = False
    pii_label: str | None = None
    header_priors: frozenset[str] = frozenset()
    min_samples: int = 2
    min_distinct: int = 1
    match_threshold: float = 0.95
    column_evidence: Callable[[list[str]], bool] | None = None
    #: The rule as written, for callers that restate it elsewhere (a SHACL
    #: shape, a database CHECK). ``regex`` applies to a whole value after
    #: ``preprocess`` and means the same in Python and in XPath, the syntax of
    #: SHACL's ``sh:pattern`` (:func:`portable_regex_problem`); ``dictionary``
    #: names the closed code list a
    #: ``dict:`` validator checks the whole value against (``None`` for any
    #: other validator, including ``slice_dict:``, which checks only a part),
    #: and ``codes`` is that list, the same set the validator checks.
    regex: str | None = None
    preprocess: tuple[str, ...] = ()
    dictionary: str | None = None
    codes: frozenset[str] | None = None
    #: The validator as the rules file names it (``"checksum:iban_mod97"``,
    #: ``"func:phone"``, ``"dict:iso4217_currency"``), or ``None``.
    validator_hook: str | None = None
    #: ``True`` when ``preprocess``, ``regex`` and ``codes`` are the whole rule.
    #: When ``False``, a rule restated from them accepts values this one
    #: rejects: a check digit, a range or a partial code list is missing. A
    #: spec built by hand rather than from the rules file is ``False``.
    fully_expressed: bool = False
    #: Stricter check used when the header does not name the type (``None``: the
    #: same ``validator`` either way).
    validator_without_header: Callable[[str], bool] | None = None
    #: Header words that say the column is something else (``version`` for IPv4).
    header_conflicts: frozenset[str] = frozenset()
    #: Header words clear enough for a code-list column with one distinct value.
    constant_priors: frozenset[str] = frozenset()
    column_repair: Callable[[Sequence[str], Mapping[str, int]], dict[str, str]] | None = None
    #: Header words that rule the type out wherever they stand (``elapsed_time``).
    header_exclusions: frozenset[str] = frozenset()
    #: Words that hint at the type only as the last word of the header: ``geo_long``
    #: is a longitude and ``long_shots`` is not.
    last_word_priors: frozenset[str] = frozenset()
    #: Whether the table's name may stand in for the header on a column called
    #: ``id`` or ``code``. Not for a year: ``seasons_by_year.id`` is not one.
    table_prior: bool = True
    #: A check on all the values together, which every match must pass.
    column_check: Callable[[list[str]], bool] | None = None
    #: Values that stand for a missing one in columns of this type, as ``00000000``
    #: does for a date. Counted with the null markers, not judged.
    null_values: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.codes is None and self.dictionary is not None:
            object.__setattr__(self, "codes", DICTIONARIES.get(self.dictionary))


@dataclass(frozen=True)
class FingerprintMatch:
    """Result of matching a column's sampled values against the registry.

    ``sample_count`` is the values judged: null markers such as ``N/A``, or ``00000000``
    among dates, are left out and counted in ``placeholder_count``. ``repaired_count``
    is how many of ``matched_count`` fit only after undoing number damage (``10001.0``,
    or a ZIP code without its leading zero). When it is not zero, stored values do not
    all fit the rule's ``regex``.
    """

    spec_id: str
    label: str
    standard: str
    tier: Tier
    is_pii: bool
    match_rate: float
    matched_count: int
    sample_count: int
    header_matched: bool
    domain: str = "general"
    pii_level: PiiLevel = "none"
    placeholder_count: int = 0
    repaired_count: int = 0

    def summary(self) -> str:
        """Compact, PII-free description suitable for an LLM naming payload."""
        pct = round(self.match_rate * 100)
        text = f"{self.label} ({self.standard}; {pct}% of {self.sample_count} values"
        if self.repaired_count:
            text += f", {self.repaired_count} damaged by storage as numbers"
        if self.placeholder_count:
            text += f", {self.placeholder_count} null markers ignored"
        return text + ")"


def _preprocess_value(value: str, ops: tuple[str, ...]) -> str:
    val = value
    for op in ops:
        if op == "trim":
            val = val.strip()
        elif op == "uppercase":
            val = val.upper()
        elif op == "lowercase":
            val = val.lower()
        elif op == "strip_spaces_hyphens":
            val = re.sub(r"[\s-]", "", val)
        elif op == "strip_url_prefix":
            val = _ORCID_URL_RE.sub("", val)
    return val


def _resolve_hook(hook_spec: str | None, spec_id: str) -> Callable[[str], bool] | None:
    if hook_spec is None:
        return None
    if ":" not in hook_spec:
        raise RuntimeError(
            f"Fingerprint '{spec_id}' has invalid validator '{hook_spec}' "
            "(expected '<kind>:<name>')"
        )
    kind, rest = hook_spec.split(":", 1)
    if kind == "checksum":
        fn = CHECKSUM_VALIDATORS.get(rest)
        if fn is None:
            raise RuntimeError(f"Fingerprint '{spec_id}' references unknown checksum '{rest}'")
        return fn
    if kind == "func":
        fn = CUSTOM_VALIDATORS.get(rest)
        if fn is None:
            raise RuntimeError(f"Fingerprint '{spec_id}' references unknown func '{rest}'")
        return fn
    if kind == "dict":
        catalog = DICTIONARIES.get(rest)
        if catalog is None:
            raise RuntimeError(f"Fingerprint '{spec_id}' references unknown dict '{rest}'")
        return lambda s, _cat=catalog: s in _cat  # type: ignore[misc]
    if kind == "slice_dict":
        parts = rest.split(":")
        if len(parts) != 3:
            raise RuntimeError(
                f"Fingerprint '{spec_id}' has invalid slice_dict '{hook_spec}' "
                "(expected 'slice_dict:<start>:<end>:<dict>')"
            )
        start, end, dict_name = int(parts[0]), int(parts[1]), parts[2]
        catalog = DICTIONARIES.get(dict_name)
        if catalog is None:
            raise RuntimeError(f"Fingerprint '{spec_id}' references unknown dict '{dict_name}'")
        return lambda s, _a=start, _b=end, _cat=catalog: s[_a:_b] in _cat  # type: ignore[misc]
    raise RuntimeError(f"Fingerprint '{spec_id}' has unknown validator kind '{kind}'")


#: Escapes that mean the same single character in Python and in XPath
#: regular expressions (XPath's SingleCharEsc). Class escapes such as ``\d``
#: and ``\s`` are left out: Python's match more characters than XPath's.
_PORTABLE_ESCAPES = frozenset("nrt\\|.?*+(){}-[]^$")


def portable_regex_problem(regex: str) -> str | None:
    """Why ``regex`` would not mean the same in Python and XPath, or ``None``.

    A registry regex must read the same as a Python ``re`` pattern (applied
    with ``fullmatch``) and as an XPath regular expression, the syntax SHACL's
    ``sh:pattern`` uses, so a caller can restate it verbatim. That rules out
    ``(?...)`` groups, flags and look-arounds, escapes other than single
    characters, possessive quantifiers and nested classes, and requires the
    pattern to be anchored with ``^`` and ``$``.
    """
    if not (regex.startswith("^") and regex.endswith("$") and not regex.endswith("\\$")):
        return "it must start with '^' and end with '$'"
    in_class = False
    i = 0
    while i < len(regex):
        c = regex[i]
        if c == "\\":
            nxt = regex[i + 1 : i + 2]
            if nxt not in _PORTABLE_ESCAPES:
                return f"escape '\\{nxt}' differs between Python and XPath"
            i += 2
            continue
        if in_class:
            if c == "[":
                return "a '[' inside a character class reads as a nested class or subtraction"
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
            if regex[i + 1 : i + 2] == "]":
                return "a class may not start with ']'"
        elif c == "(" and regex[i + 1 : i + 2] == "?":
            return "'(?' groups, flags and look-arounds are Python only"
        elif c in "*+?}" and regex[i + 1 : i + 2] == "+":
            return "possessive quantifiers are Python only"
        i += 1
    return None


def _compile_validator(
    spec_id: str,
    preprocess: tuple[str, ...],
    regex_str: str | None,
    hook_spec: str | None,
) -> Callable[[str], bool]:
    for op in preprocess:
        if op not in _VALID_PREPROCESS_OPS:
            raise RuntimeError(f"Fingerprint '{spec_id}' has unknown preprocess op '{op}'")
    if regex_str is not None:
        problem = portable_regex_problem(regex_str)
        if problem is not None:
            raise RuntimeError(f"Fingerprint '{spec_id}' regex is not portable: {problem}")
    pattern = re.compile(regex_str) if regex_str is not None else None
    hook = _resolve_hook(hook_spec, spec_id)
    if pattern is None and hook is None:
        raise RuntimeError(f"Fingerprint '{spec_id}' must define 'regex', 'validator', or both")

    def _validate(raw: str) -> bool:
        val = _preprocess_value(raw, preprocess) if preprocess else raw
        if pattern is not None and not pattern.fullmatch(val):
            return False
        return hook is None or hook(val)

    return _validate


def _word_set(entry: dict[str, Any], key: str) -> frozenset[str]:
    return frozenset(str(word).lower() for word in (entry.get(key) or ()))


def _compile_spec(entry: dict[str, Any], defaults: dict[str, Any]) -> FingerprintSpec:
    spec_id = str(entry["id"])
    tier_raw = str(entry["tier"])
    if tier_raw not in _VALID_TIERS:
        raise RuntimeError(f"Fingerprint '{spec_id}' has invalid tier '{tier_raw}'")
    pii_raw = str(entry.get("pii", defaults.get("pii", "none")))
    if pii_raw not in _VALID_PII_LEVELS:
        raise RuntimeError(f"Fingerprint '{spec_id}' has invalid pii level '{pii_raw}'")

    evidence_name = entry.get("column_evidence")
    evidence_fn: Callable[[list[str]], bool] | None = None
    if evidence_name is not None:
        evidence_fn = COLUMN_EVIDENCE_HOOKS.get(str(evidence_name))
        if evidence_fn is None:
            raise RuntimeError(
                f"Fingerprint '{spec_id}' references unknown column_evidence '{evidence_name}'"
            )

    repair_name = entry.get("column_repair")
    if repair_name is not None and str(repair_name) not in COLUMN_REPAIR_HOOKS:
        raise RuntimeError(
            f"Fingerprint '{spec_id}' references unknown column_repair '{repair_name}'"
        )

    check_name = entry.get("column_check")
    if check_name is not None and str(check_name) not in COLUMN_CHECK_HOOKS:
        raise RuntimeError(
            f"Fingerprint '{spec_id}' references unknown column_check '{check_name}'"
        )

    raw_preprocess = entry.get("preprocess", defaults.get("preprocess", ()))
    preprocess = tuple(str(op) for op in (raw_preprocess or ()))
    regex_str = entry.get("regex")
    hook_spec = entry.get("validator")
    validator = _compile_validator(
        spec_id,
        preprocess,
        str(regex_str) if regex_str is not None else None,
        str(hook_spec) if hook_spec is not None else None,
    )

    strict_hook = entry.get("validator_without_header")
    pii_label_raw = entry.get("pii_label")
    hook = str(hook_spec) if hook_spec is not None else None
    dictionary = hook.split(":", 1)[1] if hook is not None and hook.startswith("dict:") else None
    return FingerprintSpec(
        spec_id=spec_id,
        label=str(entry["label"]),
        standard=str(entry["standard"]),
        tier=tier_raw,  # type: ignore[arg-type]
        validator=validator,
        domain=str(entry.get("domain", "general")),
        pii_level=pii_raw,  # type: ignore[arg-type]
        is_pii=pii_raw in _PII_WITHHOLD_LEVELS,
        pii_label=str(pii_label_raw) if pii_label_raw is not None else None,
        header_priors=_word_set(entry, "header_priors"),
        min_samples=int(entry.get("min_samples", defaults.get("min_samples", 2))),
        min_distinct=int(entry.get("min_distinct", defaults.get("min_distinct", 1))),
        match_threshold=float(entry.get("match_threshold", defaults.get("match_threshold", 0.95))),
        column_evidence=evidence_fn,
        regex=str(regex_str) if regex_str is not None else None,
        preprocess=preprocess,
        dictionary=dictionary,
        codes=DICTIONARIES[dictionary] if dictionary is not None else None,
        validator_hook=hook,
        fully_expressed=hook is None or dictionary is not None,
        validator_without_header=(
            _compile_validator(
                spec_id,
                preprocess,
                str(regex_str) if regex_str is not None else None,
                str(strict_hook),
            )
            if strict_hook is not None
            else None
        ),
        header_conflicts=_word_set(entry, "header_conflicts"),
        constant_priors=_word_set(entry, "constant_priors"),
        column_repair=COLUMN_REPAIR_HOOKS[str(repair_name)] if repair_name is not None else None,
        header_exclusions=_word_set(entry, "header_exclusions"),
        last_word_priors=_word_set(entry, "last_word_priors"),
        table_prior=bool(entry.get("table_prior", True)),
        column_check=COLUMN_CHECK_HOOKS[str(check_name)] if check_name is not None else None,
        null_values=frozenset(str(v) for v in (entry.get("null_values") or ())),
    )


@lru_cache(maxsize=1)
def load_fingerprint_specs() -> tuple[FingerprintSpec, ...]:
    """Load and compile all fingerprint specs from ``fingerprints.yaml``."""
    try:
        raw = (
            _resources.files(_DATA_PACKAGE).joinpath(_REGISTRY_FILENAME).read_text(encoding="utf-8")
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Fingerprint registry '{_REGISTRY_FILENAME}' missing from {_DATA_PACKAGE}"
        ) from exc

    data = yaml.safe_load(raw)
    if not isinstance(data, dict) or not isinstance(data.get("fingerprints"), list):
        raise RuntimeError(
            f"Fingerprint registry '{_REGISTRY_FILENAME}' must define a 'fingerprints' list"
        )

    defaults = data.get("defaults") or {}
    specs: list[FingerprintSpec] = []
    seen_ids: set[str] = set()
    for entry in data["fingerprints"]:
        if not isinstance(entry, dict) or "id" not in entry:
            raise RuntimeError(f"Malformed fingerprint entry in '{_REGISTRY_FILENAME}'")
        spec = _compile_spec(entry, defaults)
        if spec.spec_id in seen_ids:
            raise RuntimeError(f"Duplicate fingerprint id '{spec.spec_id}'")
        seen_ids.add(spec.spec_id)
        specs.append(spec)
    return tuple(specs)


UNIVERSAL_SPECS: tuple[FingerprintSpec, ...] = load_fingerprint_specs()
_SPECS_BY_ID: dict[str, FingerprintSpec] = {spec.spec_id: spec for spec in UNIVERSAL_SPECS}


def spec_by_id(spec_id: str) -> FingerprintSpec | None:
    """The rule a match's ``spec_id`` names, or ``None`` if there is none."""
    return _SPECS_BY_ID.get(spec_id)


# Value-level PII specs used by pii_value_kind (order matters: more specific first).
_VALUE_PII_SPECS: tuple[FingerprintSpec, ...] = tuple(
    spec for spec in UNIVERSAL_SPECS if spec.is_pii and spec.pii_label is not None
)


def _has_header_prior(tokens: list[str], joined: str, priors: frozenset[str]) -> bool:
    if not priors:
        return False
    if any(t in priors for t in tokens):
        return True
    return any(p in joined for p in priors if len(p) >= 4)


def _header_names(spec: FingerprintSpec, tokens: list[str], joined: str) -> bool:
    """Whether the column's own name hints at the type."""
    if tokens and tokens[-1] in spec.last_word_priors:
        return True
    return _has_header_prior(tokens, joined, spec.header_priors)


def _header_says_otherwise(spec: FingerprintSpec, tokens: list[str], prior: bool) -> bool:
    """Whether the header names a different type, as ``app_version`` does for IPv4.

    When it names both, the last word decides: ``host_version`` is a version and
    ``release_host`` a host. An exclusion decides wherever it stands.
    """
    if any(t in spec.header_exclusions for t in tokens):
        return True
    conflicts = spec.header_conflicts
    if not conflicts or not tokens:
        return False
    return tokens[-1] in conflicts or (not prior and any(t in conflicts for t in tokens))


def _validator_for(spec: FingerprintSpec, prior: bool) -> Callable[[str], bool]:
    if prior or spec.validator_without_header is None:
        return spec.validator
    return spec.validator_without_header


def pii_value_kind(value: str, *, column_name: str | None = None) -> str | None:
    """Return a personal-data label for one raw value, or ``None``.

    ``column_name`` settles values that could be several things: ``555-0100`` is
    a phone number in a column called ``phone``, and ``1.2.3.4`` is no IP address
    in one called ``app_version``. Without it, a phone number must be recognisable
    on its own (:func:`is_full_phone`) and ``1.2.3.4`` is an IP address.

    Given the same column name, this and :func:`fingerprint_column` run the same
    checks on a value.
    """
    v = value.strip()
    if not v:
        return None
    tokens = header_tokens(column_name or "")
    joined = "_".join(tokens)
    for spec in _VALUE_PII_SPECS:
        prior = _header_names(spec, tokens, joined)
        if _header_says_otherwise(spec, tokens, prior):
            continue
        if _validator_for(spec, prior)(v):
            return spec.pii_label
    return None


@dataclass
class _Tally:
    """How one rule judged a column's values."""

    matched: int = 0
    judged: int = 0
    placeholders: int = 0
    repaired: int = 0
    codes: set[str] = field(default_factory=set)


def _tally(
    spec: FingerprintSpec,
    counts: Mapping[str, int],
    placeholders: set[str],
    tokens: list[str],
    prior: bool,
) -> _Tally:
    """Judge each distinct value once, undoing number damage if ``prior``."""
    validator = _validator_for(spec, prior)
    whole: dict[str, str] = {}
    lost: dict[str, str] = {}
    if prior:
        whole = {v: m.group(1) for v in counts if (m := _INTEGRAL_FLOAT_RE.match(v))}
        if spec.column_repair is not None:
            as_whole: Counter[str] = Counter()
            for v, n in counts.items():
                if v not in placeholders:
                    as_whole[whole.get(v, v)] += n
            lost = spec.column_repair(tokens, as_whole)

    result = _Tally()
    for v, n in counts.items():
        code = v
        ok = validator(v)
        if not ok and prior:
            code = whole.get(v, v)
            code = lost.get(code, code)
            ok = code != v and validator(code)
            if ok:
                result.repaired += n
        if ok:
            result.matched += n
            result.codes.add(code)
        elif v in placeholders or whole.get(v, v) in spec.null_values:
            result.placeholders += n
            continue
        result.judged += n
    return result


def _enough_distinct(
    spec: FingerprintSpec, codes: set[str], tokens: list[str], prior: bool
) -> bool:
    """Whether the distinct values that matched are enough to trust the rule."""
    if spec.tier != "dictionary":
        return prior or len(codes) >= spec.min_distinct
    if not prior:
        return sum(code.lower() not in _EVERYDAY_WORDS for code in codes) >= spec.min_distinct
    if len(codes) >= 2:
        return True
    return any(t in spec.constant_priors for t in tokens) and not any(
        code.lower() in _NOT_A_CONSTANT_CODE for code in codes
    )


def fingerprint_column(
    column_name: str,
    values: Sequence[Any],
    *,
    table_name: str | None = None,
    specs: Sequence[FingerprintSpec] = UNIVERSAL_SPECS,
) -> FingerprintMatch | None:
    """Classify a column against standardized fingerprints, or return ``None``.

    Applies three-tier gating and suppresses ambiguous dictionary ties (e.g. a
    column holding only ``CA``, ``DE``, ``IN``, ``PA`` with no header hint
    matches both USPS states and ISO-3166 alpha-2 identically, so neither is
    guessed).
    """
    cleaned = [text for v in values if v is not None and (text := str(v).strip())]
    counts = Counter(cleaned)
    placeholders = {v for v in counts if v.lower() in PLACEHOLDERS}
    present = [v for v in cleaned if v not in placeholders]
    if not present:
        return None
    tokens = header_tokens(column_name)
    joined = "_".join(tokens)
    table_tokens = header_tokens(table_name or "")
    all_tokens = tokens + table_tokens

    tier_rank = {"checksum": 3, "prior_required": 2, "dictionary": 1}
    candidates: list[tuple[tuple[int, int, float, int], FingerprintMatch]] = []

    for spec in specs:
        if len(cleaned) < spec.min_samples:
            continue
        prior = _header_names(spec, tokens, joined)
        if _header_says_otherwise(spec, tokens, prior):
            continue
        # Allow table-name prior only for prior_required specs on generic column names
        if (
            not prior
            and spec.table_prior
            and spec.tier == "prior_required"
            and tokens
            and tokens[-1] in {"code", "id", "num", "number", "no"}
        ):
            prior = _has_header_prior(table_tokens, "_".join(table_tokens), spec.header_priors)

        if (
            spec.tier == "prior_required"
            and not prior
            and not (spec.column_evidence and spec.column_evidence(present))
        ):
            continue

        tally = _tally(spec, counts, placeholders, tokens, prior)
        if not tally.matched or tally.judged < spec.min_samples:
            continue
        rate = tally.matched / tally.judged
        if rate < spec.match_threshold or not _enough_distinct(spec, tally.codes, tokens, prior):
            continue
        if spec.column_check is not None and not spec.column_check(present):
            continue

        match = FingerprintMatch(
            spec_id=spec.spec_id,
            label=spec.label,
            standard=spec.standard,
            tier=spec.tier,
            is_pii=spec.is_pii,
            match_rate=rate,
            matched_count=tally.matched,
            sample_count=tally.judged,
            header_matched=prior,
            domain=spec.domain,
            pii_level=spec.pii_level,
            placeholder_count=tally.placeholders,
            repaired_count=tally.repaired,
        )
        # Score prioritizes: (tier, header_prior, match_rate, any_header_or_table_prior).
        # Because Python's sort is stable, YAML order breaks exact ties (more specific first).
        score = (
            tier_rank[spec.tier],
            1 if prior else 0,
            round(rate, 4),
            1 if (prior or _has_header_prior(all_tokens, joined, spec.header_priors)) else 0,
        )
        candidates.append((score, match))

    if not candidates:
        return None

    candidates.sort(key=lambda item: item[0], reverse=True)
    top_score, top_match = candidates[0]

    # Ambiguity suppression: if two dictionary specs tie at the exact top score
    # with no header prior breaking the tie, refuse to guess.
    if (
        len(candidates) > 1
        and top_match.tier == "dictionary"
        and not top_match.header_matched
        and candidates[1][0] == top_score
        and candidates[1][1].tier == "dictionary"
    ):
        return None

    return top_match
