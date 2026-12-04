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
