"""The package's public surface and the value-level personal-data detector."""

from __future__ import annotations

import importlib.metadata
import re

import pytest

import column_fingerprints as cf
from column_fingerprints import core

JWT = (
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)


def test_every_exported_name_exists() -> None:
    for name in cf.__all__:
        assert hasattr(cf, name), name


def test_version_matches_the_installed_distribution() -> None:
    assert cf.__version__ == importlib.metadata.version("column-fingerprints")


def test_the_rules_file_ships_with_the_package() -> None:
    assert len(cf.UNIVERSAL_SPECS) == len(cf.load_fingerprint_specs())
    assert len(cf.UNIVERSAL_SPECS) >= 44


@pytest.mark.parametrize(
    ("value", "label"),
    [
        ("GB82WEST12345698765432", "IBAN"),
        ("4111111111111111", "payment-card number"),
        ("ada@example.org", "email address"),
        ("123-45-6789", "social-security number"),
        (JWT, "auth token"),
        ("192.168.10.4", "IP address"),
        ("2001:db8::1", "IP address"),
    ],
)
def test_pii_value_kind_labels_personal_data(value: str, label: str) -> None:
    assert cf.pii_value_kind(value) == label


@pytest.mark.parametrize(
    "value",
    [
        "GB83WEST12345698765432",  # IBAN with a wrong check digit
        "000-45-6789",  # SSN area 000 is never issued
        "666-45-6789",  # nor is 666
        "7732-18-5",  # a CAS registry number, not a phone number
        "123456789",  # a bare nine-digit number is not an SSN
        "",
        "   ",
    ],
)
def test_pii_value_kind_leaves_other_values_alone(value: str) -> None:
    assert cf.pii_value_kind(value) is None


def test_a_match_summary_repeats_no_value() -> None:
    values = ["GB82WEST12345698765432", "DE89370400440532013000"]
    match = cf.fingerprint_column("iban", values)
    assert match is not None
    assert match.spec_id == "iban"
    summary = match.summary()
    assert all(v not in summary for v in values)


def test_a_rule_keeps_its_regex_and_preprocessing() -> None:
    spec = cf.spec_by_id("iban")
    assert spec is not None
    assert spec.regex == r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$"
    assert spec.preprocess == ("trim", "uppercase", "strip_spaces_hyphens")
    assert spec.dictionary is None
    assert spec.codes is None


def test_a_rule_without_its_own_preprocessing_takes_the_default() -> None:
    spec = cf.spec_by_id("email")
    assert spec is not None
    assert spec.preprocess == ("trim",)


def test_a_code_list_rule_names_its_list() -> None:
    spec = cf.spec_by_id("iso_currency")
    assert spec is not None
    assert spec.dictionary == "iso4217_currency"
    assert spec.codes is not None
    assert "USD" in spec.codes
    assert spec.codes == cf.DICTIONARIES["iso4217_currency"]


def test_a_partial_code_list_check_is_not_a_code_list() -> None:
    # SWIFT/BIC checks only characters 5-6 against ISO 3166; the whole value
    # is not on that list, so a caller must not restate it as one.
    spec = cf.spec_by_id("swift_bic")
    assert spec is not None
    assert spec.dictionary is None
    assert spec.codes is None


def test_a_rule_with_only_a_validator_has_no_regex() -> None:
    spec = cf.spec_by_id("ipv6")
    assert spec is not None
    assert spec.regex is None
    assert spec.validator_hook == "func:ipv6"
    assert not spec.fully_expressed


def test_a_rule_with_a_check_digit_says_its_regex_is_not_the_whole_rule() -> None:
    spec = cf.spec_by_id("iban")
    assert spec is not None
    assert spec.validator_hook == "checksum:iban_mod97"
    assert not spec.fully_expressed
    # The regex alone accepts a wrong check digit that the rule rejects.
    bad_check_digit = "GB83WEST12345698765432"
    assert spec.regex is not None
    assert re.match(spec.regex, bad_check_digit)
    assert not spec.validator(bad_check_digit)


def test_a_code_list_rule_is_fully_expressed() -> None:
    spec = cf.spec_by_id("iso_currency")
    assert spec is not None
    assert spec.validator_hook == "dict:iso4217_currency"
    assert spec.fully_expressed


def test_iana_time_zones_are_a_code_list() -> None:
    spec = cf.spec_by_id("iana_timezone")
    assert spec is not None
    assert spec.fully_expressed
    assert spec.codes is not None
    assert "Europe/London" in spec.codes
    assert "UTC" in spec.codes
    assert "EST" not in spec.codes
    assert all(spec.validator(tz) == (tz in spec.codes) for tz in ("Asia/Tokyo", "Mars/Base"))


@pytest.mark.parametrize("spec", cf.UNIVERSAL_SPECS, ids=lambda s: s.spec_id)
def test_fully_expressed_means_no_check_beyond_regex_and_codes(spec: cf.FingerprintSpec) -> None:
    hook = spec.validator_hook
    assert spec.fully_expressed == (hook is None or hook.startswith("dict:"))
    assert (spec.codes is not None) == (spec.dictionary is not None)


def test_codes_are_the_list_the_validator_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    spec = cf.spec_by_id("iso_currency")
    assert spec is not None
    monkeypatch.setitem(cf.DICTIONARIES, "iso4217_currency", frozenset({"ZZZ"}))
    assert spec.codes is not None
    assert "USD" in spec.codes
    assert spec.validator("USD")


def test_a_hand_built_spec_is_not_fully_expressed_and_takes_its_codes() -> None:
    spec = cf.FingerprintSpec(
        spec_id="custom",
        label="Custom",
        standard="none",
        tier="dictionary",
        validator=lambda s: s in cf.DICTIONARIES["usps_states"],
        dictionary="usps_states",
    )
    assert not spec.fully_expressed
    assert spec.codes == cf.DICTIONARIES["usps_states"]


def test_an_unknown_rule_is_none() -> None:
    assert cf.spec_by_id("no_such_rule") is None


def test_every_match_names_a_rule() -> None:
    match = cf.fingerprint_column("currency", ["USD", "EUR", "GBP", "JPY", "USD"])
    assert match is not None
    spec = cf.spec_by_id(match.spec_id)
    assert spec is not None
    assert spec.label == match.label


@pytest.mark.parametrize("spec", cf.UNIVERSAL_SPECS, ids=lambda s: s.spec_id)
def test_every_regex_means_the_same_in_python_and_xpath(spec: cf.FingerprintSpec) -> None:
    if spec.regex is not None:
        assert cf.portable_regex_problem(spec.regex) is None


@pytest.mark.parametrize(
    ("regex", "problem"),
    [
        (r"^[0-9]{3}$", None),
        (r"^(ab|cd)?[+-]\.[0-9]$", None),
        (r"^\d{3}$", "escape '\\d'"),
        (r"^[^@\s]+$", "escape '\\s'"),
        (r"(?i)^abc$", "start with '^'"),
        (r"^(?:ab)+$", "'(?'"),
        (r"^(?!000)[0-9]{5}$", "'(?'"),
        (r"^[a-z-[aeiou]]$", "nested class"),
        (r"^a++$", "possessive"),
        (r"^abc", "end with '$'"),
        (r"^abc\$", "end with '$'"),
    ],
)
def test_portable_regex_problem_names_what_is_python_only(regex: str, problem: str | None) -> None:
    found = cf.portable_regex_problem(regex)
    if problem is None:
        assert found is None
    else:
        assert found is not None and problem in found


def test_a_registry_regex_with_python_only_syntax_fails_at_load() -> None:
    entry = {"id": "bad", "label": "Bad", "standard": "x", "tier": "checksum", "regex": r"^\d$"}
    with pytest.raises(RuntimeError, match="not portable"):
        core._compile_spec(entry, {})


@pytest.mark.parametrize(
    ("spec_id", "value"),
    [
        ("ssn", "123-45-٣6789"),
        ("ipv4", "10.0.0.٣2"),
        ("us_zip", "1000٣"),
        ("npi", "123456789٣"),
    ],
)
def test_a_digit_from_another_script_is_not_a_digit(spec_id: str, value: str) -> None:
    spec = cf.spec_by_id(spec_id)
    assert spec is not None
    assert not spec.validator(value)


def test_url_scheme_is_case_insensitive_without_a_flag() -> None:
    spec = cf.spec_by_id("url")
    assert spec is not None
    assert spec.regex is not None and "(?" not in spec.regex
    assert all(spec.validator(v) for v in ("HTTP://a.com", "hTTpS://a.com/x", "FTP://f"))
    assert not spec.validator("gopher://a.com")


def test_zip_never_starts_with_000_without_a_look_ahead() -> None:
    spec = cf.spec_by_id("us_zip")
    assert spec is not None
    assert spec.fully_expressed
    assert not spec.validator("00012")
    assert all(spec.validator(v) for v in ("00123", "02134", "10001", "99999-1234"))


def test_a_uei_with_a_nine_digit_run_is_checked_by_its_validator() -> None:
    spec = cf.spec_by_id("us_sam_uei")
    assert spec is not None
    assert spec.validator_hook == "func:sam_uei"
    assert not spec.fully_expressed
    assert spec.validator("J7M9HPTGJ1S8")
    assert not spec.validator("A123456789BC")
    # The first character is not part of the run the rule looks for.
    assert spec.validator("112345678ABC")
