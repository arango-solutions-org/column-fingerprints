"""The package's public surface and the value-level personal-data detector."""

from __future__ import annotations

import importlib.metadata

import pytest

import column_fingerprints as cf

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
    assert spec.regex == r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$"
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


def test_an_unknown_rule_is_none() -> None:
    assert cf.spec_by_id("no_such_rule") is None


def test_every_match_names_a_rule() -> None:
    match = cf.fingerprint_column("currency", ["USD", "EUR", "GBP", "JPY", "USD"])
    assert match is not None
    spec = cf.spec_by_id(match.spec_id)
    assert spec is not None
    assert spec.label == match.label
