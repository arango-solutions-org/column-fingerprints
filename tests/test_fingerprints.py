"""Unit tests for deterministic column fingerprinting."""

from __future__ import annotations

from datetime import date

import pytest

from column_fingerprints import core as cf


class TestChecksums:
    def test_luhn_valid_and_invalid(self):
        assert cf.luhn_ok("4111111111111111")
        assert not cf.luhn_ok("4111111111111112")
        assert not cf.luhn_ok("")
        assert not cf.luhn_ok("4111abcd")

    def test_iban_uses_mod97(self):
        # Standard ISO 13616 examples: UK, Germany, Netherlands
        assert cf.is_iban("GB82WEST12345698765432")
        assert cf.is_iban("DE89 3704 0044 0532 0130 00")
        assert cf.is_iban("NL91ABNA0417164300")
        # Bad check digit fails
        assert not cf.is_iban("GB83WEST12345698765432")
        # Invalid country prefix fails
        assert not cf.is_iban("ZZ82WEST12345698765432")

    def test_lei_uses_mod97(self):
        # Valid ISO 17442 LEIs (e.g. Apple Inc., Microsoft Corp., JPMorgan Chase)
        assert cf.is_lei("HWUPKR0MPOU8FGXBT394")
        assert cf.is_lei("INR2EJN1ERAN0W5ZP974")
        # Corrupted check digit fails
        assert not cf.is_lei("HWUPKR0MPOU8FGXBT395")
        # Pure 20-digit integer is rejected
        assert not cf.is_lei("12345678901234567890")

    def test_aba_routing_checksum_and_prefix(self):
        # Federal Reserve / Chase valid ABA numbers
        assert cf.is_aba_routing("021000021")
        assert cf.is_aba_routing("121000248")
        # Off-by-one check digit fails
        assert not cf.is_aba_routing("021000022")
        # Invalid prefix (19 is unassigned) fails
        assert not cf.is_aba_routing("191000021")
        # All-zeros passes weighted mod-10 mathematically but must be rejected
        assert not cf.is_aba_routing("000000000")

    def test_payment_card_enforces_iin_issuer_prefixes(self):
        # Valid Visa / Mastercard / Amex / Discover
        assert cf.is_payment_card("4111 1111 1111 1111")
        assert cf.is_payment_card("378282246310005")
        assert cf.is_payment_card("5555555555554444")
        assert cf.is_payment_card("6011111111111117")
        # Valid Luhn 16-digit number with non-card prefix (9999...) must NOT match
        assert cf.luhn_ok("9999999999999995")
        assert not cf.is_payment_card("9999999999999995")
        # 15-digit IMEI starting with 35 must NOT match JCB (16-19 digits) or Amex (34/37)
        assert cf.luhn_ok("352099001761481")
        assert not cf.is_payment_card("352099001761481")

    def test_cusip_modified_luhn(self):
        # Apple, Microsoft, Alphabet, Meta
        assert cf.is_cusip("037833100")
        assert cf.is_cusip("594918104")
        assert cf.is_cusip("02079K305")
        assert cf.is_cusip("30303M102")
        assert not cf.is_cusip("037833101")
        assert not cf.is_cusip("02079K304")

    def test_isin_country_prefix_and_expanded_luhn(self):
        # Apple, Microsoft, Euroclear international (XS)
        assert cf.is_isin("US0378331005")
        assert cf.is_isin("US5949181045")
        assert cf.is_isin("XS2010039035")
        assert not cf.is_isin("US0378331006")
        assert not cf.is_isin("ZZ0378331005")

    def test_gs1_gtin_mod10(self):
        # EAN-13, UPC-A (12), GTIN-8, ITF-14
        assert cf.is_gtin("4006381333931")
        assert cf.is_gtin("036000291452")
        assert cf.is_gtin("96385074")
        assert cf.is_gtin("00012345600012")
        assert not cf.is_gtin("4006381333932")
        assert not cf.is_gtin("00000000")

    def test_vin_strict_mod11(self):
        # Valid North American VINs (9th char check digit, including 'X' case)
        assert cf.is_vin("1HGCM82633A004352")
        assert cf.is_vin("1M8GDM9AXKP042788")
        # Wrong check digit fails
        assert not cf.is_vin("1HGCM82643A004352")
        # Forbidden letters I, O, Q fail
        assert not cf.is_vin("1HGCM82633I004352")

    def test_bic_container_iso6346_mod11(self):
        # ISO 6346 official reference example + second container
        assert cf.is_bic_container("CSQU3054383")
        assert cf.is_bic_container("MSCU 123456-6")
        assert not cf.is_bic_container("CSQU3054384")
        # Invalid category identifier (must be U, J, or Z)
        assert not cf.is_bic_container("CSQX3054383")

    def test_orcid_iso7064_mod11_2_and_url_prefix(self):
        assert cf.is_orcid("0000-0002-1825-0097")
        assert cf.is_orcid("https://orcid.org/0000-0001-5109-3700")
        assert cf.is_orcid("0000-0002-1694-233X")
        assert not cf.is_orcid("0000-0002-1825-0098")
        # Bare 16-digit card numbers must not match ORCID
        assert not cf.is_orcid("4111111111111111")

    def test_cas_rn_mod10(self):
        # Water, Aspirin, Caffeine
        assert cf.is_cas_rn("7732-18-5")
        assert cf.is_cas_rn("50-78-2")
        assert cf.is_cas_rn("58-08-2")
        assert not cf.is_cas_rn("7732-18-6")

    def test_npi_luhn_with_80840_prefix(self):
        # Valid CMS NPIs (10 digits starting with 1 or 2, Luhn("80840" + npi))
        assert cf.is_npi("1234567893")
        assert cf.is_npi("1003000126")
        assert not cf.is_npi("1234567894")
        assert not cf.is_npi("3234567893")  # must start with 1 or 2

    def test_ssn_rules(self):
        assert cf.is_ssn("123-45-6789")
        assert not cf.is_ssn("000-45-6789")
        assert not cf.is_ssn("666-45-6789")
        assert not cf.is_ssn("900-45-6789")
        assert not cf.is_ssn("123-00-6789")
        assert not cf.is_ssn("123-45-0000")


class TestTierAFingerprints:
    @pytest.mark.parametrize(
        ("col", "values", "expected_id"),
        [
            (
                "c1",
                ["GB82WEST12345698765432", "DE89370400440532013000", "NL91ABNA0417164300"],
                "iban",
            ),
            ("c1", ["HWUPKR0MPOU8FGXBT394", "INR2EJN1ERAN0W5ZP974"], "lei"),
            ("c1", ["4111 1111 1111 1111", "4000 0000 0000 0002"], "payment_card"),
            ("c1", ["a@example.com", "b@test.org"], "email"),
            ("c1", ["123-45-6789", "234-56-7890"], "ssn"),
            (
                "c1",
                [
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiI5ODc2NTQzMjEwIn0.abcDEF1234567890_-XYZ",
                ],
                "jwt",
            ),
            (
                "c1",
                [
                    "550e8400-e29b-41d4-a716-446655440000",
                    "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                ],
                "uuid",
            ),
            (
                "c1",
                ["01ARZ3NDEKTSV4RRFFQ69G5FAV", "01BX5ZZKBKACTAV9WEVGEMMVRZ"],
                "ulid",
            ),
            ("c1", ["https://example.com/a", "http://arango.com/docs"], "url"),
            ("c1", ["192.168.1.1", "10.0.0.42"], "ipv4"),
            ("c1", ["2001:0db8:85a3::8a2e:0370:7334", "fe80::1"], "ipv6"),
            ("c1", ["00:1A:2B:3C:4D:5E", "AA:BB:CC:DD:EE:FF"], "mac_address"),
            ("c1", ["2024-01-15", "2024-02-29", "2023-12-31"], "iso_date"),
            (
                "c1",
                ["2024-01-15T10:30:00Z", "2024-02-29T23:59:59+02:00"],
                "iso_timestamp",
            ),
            ("c1", ["America/Chicago", "Europe/Berlin", "Asia/Tokyo"], "iana_timezone"),
            ("c1", ["en-US", "fr-CA", "de-DE"], "bcp47_locale"),
            ("c1", ["K1A 0B1", "M5V 3L9", "H3Z 2Y7"], "ca_postal"),
            ("c1", ["SW1A 1AA", "EC1A 1BB", "W1A 0AX"], "uk_postal"),
            ("c1", ["1.0.0", "2.3.4-rc.1", "v0.16.1"], "semver"),
            ("c1", ["#00576e", "#ffffff", "#e7000a"], "hex_color"),
            ("c1", ["a" * 32 + "1" * 32, "b" * 32 + "2" * 32], "sha256_hash"),
            ("c1", ["+1 (512) 555-0100", "+1 (212) 555-0199", "+44 20 7946 0958"], "phone"),
        ],
    )
    def test_detects_tier_a_without_header_hint(self, col, values, expected_id):
        match = cf.fingerprint_column(col, values)
        assert match is not None
        assert match.spec_id == expected_id
        assert match.match_rate == 1.0


class TestTierBDictionariesAndAmbiguity:
    def test_us_states_detected_with_sufficient_distinct_values(self):
        match = cf.fingerprint_column("loc", ["TX", "NY", "FL", "OH", "WA"])
        assert match is not None
        assert match.spec_id == "us_state_code"

    def test_iso_country_alpha2_detected(self):
        match = cf.fingerprint_column("loc", ["US", "GB", "FR", "JP", "BR"])
        assert match is not None
        assert match.spec_id == "iso_country_alpha2"

    def test_iso_country_alpha3_detected(self):
        match = cf.fingerprint_column("loc", ["USA", "GBR", "FRA", "JPN"])
        assert match is not None
        assert match.spec_id == "iso_country_alpha3"

    def test_iso_currency_detected(self):
        match = cf.fingerprint_column("unit", ["USD", "EUR", "GBP", "JPY"])
        assert match is not None
        assert match.spec_id == "iso_currency"

    def test_iso_language_detected(self):
        match = cf.fingerprint_column("txt", ["en", "fr", "de", "es"])
        assert match is not None
        assert match.spec_id == "iso_language_alpha2"

    def test_two_value_column_does_not_false_positive_without_prior(self):
        # IN / OR are both USPS states and English words; 2 distinct values must not fire.
        assert cf.fingerprint_column("flag", ["IN", "OR", "IN", "OR"]) is None

    def test_overlapping_state_and_country_codes_require_prior_when_ambiguous(self):
        # CA, DE, IN, PA are all BOTH valid USPS states AND valid ISO 3166-1 alpha-2 countries.
        ambiguous = ["CA", "DE", "IN", "PA"]
        assert cf.fingerprint_column("code", ambiguous) is None
        assert cf.fingerprint_column("state_code", ambiguous).spec_id == "us_state_code"
        assert cf.fingerprint_column("country_code", ambiguous).spec_id == "iso_country_alpha2"


class TestTierCCollisionResistance:
    def test_plain_five_digit_ids_are_not_zip_codes(self):
        assert cf.fingerprint_column("item_id", ["10001", "10002", "10003", "10004"]) is None

    def test_zip_detected_by_header_or_format_evidence(self):
        assert cf.fingerprint_column("zip_code", ["78701", "10001", "94107"]).spec_id == "us_zip"
        # A leading zero is not evidence: zero-padded five-digit ids have one too.
        assert cf.fingerprint_column("loc", ["02138", "10001", "78701"]) is None
        assert cf.fingerprint_column("zip", ["02138", "10001", "78701"]).spec_id == "us_zip"
        assert (
            cf.fingerprint_column("loc", ["78701-1234", "10001-0001", "94107-2222"]).spec_id
            == "us_zip"
        )  # ZIP+4

    def test_duns_ein_aba_npi_require_prior_or_strict_format(self):
        nine_digits = ["123456789", "234567890", "345678901"]
        assert cf.fingerprint_column("order_num", nine_digits) is None
        assert cf.fingerprint_column("duns_number", nine_digits).spec_id == "duns"
        assert cf.fingerprint_column("ein", ["12-3456789", "45-6789012"]).spec_id == "us_ein"
        assert cf.fingerprint_column("tax_col", ["12-3456789", "45-6789012"]).spec_id == "us_ein"
        assert (
            cf.fingerprint_column("routing_number", ["021000021", "121000248"]).spec_id
            == "aba_routing"
        )
        assert cf.fingerprint_column("provider_npi", ["1234567893", "1003000126"]).spec_id == "npi"

    def test_eight_letter_words_are_not_swift_bic(self):
        # "STANDARD" has "AR" at pos 4:6 — must NOT match SWIFT/BIC without a header prior.
        assert cf.fingerprint_column("tier", ["STANDARD", "COMPLETE", "FINISHED"]) is None
        assert (
            cf.fingerprint_column("swift_bic", ["DEUTDEFF", "CHASUS33", "BNPAFRPPXXX"]).spec_id
            == "swift_bic"
        )

    def test_unix_epoch_requires_header_prior(self):
        epochs = ["1700000000", "1700086400", "1700172800"]
        assert cf.fingerprint_column("metric_val", epochs) is None
        assert cf.fingerprint_column("created_ts", epochs).spec_id == "unix_epoch"


class TestDomainPackFingerprints:
    @pytest.mark.parametrize(
        ("col", "values", "expected_id"),
        [
            ("c1", ["US0378331005", "US5949181045", "XS2010039035"], "isin"),
            ("c1", ["1HGCM82633A004352", "1M8GDM9AXKP042788"], "vin"),
            ("c1", ["CSQU3054383", "MSCU1234566"], "bic_container"),
            (
                "c1",
                ["https://orcid.org/0000-0002-1825-0097", "https://orcid.org/0000-0001-5109-3700"],
                "orcid",
            ),
            ("c1", ["0000-0002-1825-0097", "0000-0002-1694-233X"], "orcid"),
            ("c1", ["7732-18-5", "50-78-2", "58-08-2"], "cas_rn"),
        ],
    )
    def test_tier_a_domain_packs_detect_without_header_hint(self, col, values, expected_id):
        match = cf.fingerprint_column(col, values)
        assert match is not None
        assert match.spec_id == expected_id
        assert match.match_rate == 1.0

    def test_tier_c_domain_packs_require_header_prior_or_evidence(self):
        # CUSIP: guarded against generic 9-digit columns
        cusips = ["037833100", "594918104", "02079K305"]
        assert cf.fingerprint_column("code", cusips) is None
        assert cf.fingerprint_column("cusip_id", cusips).spec_id == "cusip"

        # GTIN / EAN-13: guarded against generic 13-digit numbers
        eans = ["4006381333931", "0036000291452"]
        assert cf.fingerprint_column("item_code", eans) is None
        assert cf.fingerprint_column("product_ean", eans).spec_id == "gtin"

        # ICD-10-CM: 3-char SKU codes must NOT trigger without header prior
        skus = ["A12", "B04", "C99", "E11.9"]
        assert cf.fingerprint_column("warehouse_bin", skus) is None
        match = cf.fingerprint_column("primary_icd10", skus)
        assert match is not None
        assert match.spec_id == "icd10_cm"
        assert match.is_pii is True
        assert match.pii_level == "sensitive"

        # SAM.gov UEI: random 12-char alphanumeric IDs require prior
        ueis = ["J6H4H8J9K2L3", "M9N2P4Q6R8S1"]
        assert cf.fingerprint_column("record_key", ueis) is None
        assert cf.fingerprint_column("vendor_uei", ueis).spec_id == "us_sam_uei"

        # H3 spatial index: res-9 trailing-ff evidence fires even on cryptic headers;
        # res-15 (no trailing ff) requires header prior.
        res9_cells = ["8928308280fffff", "89283082803ffff"]
        assert cf.fingerprint_column("c1", res9_cells).spec_id == "h3_index"
        res15_cells = ["8f2830828052d25", "8f2830828052d26"]
        assert cf.fingerprint_column("token_id", res15_cells) is None
        assert cf.fingerprint_column("h3_index", res15_cells).spec_id == "h3_index"

        # IMEI: 15-digit Luhn requires header prior and loses to Amex PAN
        imeis = ["352099001761481", "490154203237518"]
        assert cf.fingerprint_column("serial_num", imeis) is None
        imei_match = cf.fingerprint_column("device_imei", imeis)
        assert imei_match is not None
        assert imei_match.spec_id == "imei"
        assert imei_match.is_pii is True

    def test_amex_15_digit_pan_wins_over_imei(self):
        amex = ["378282246310005", "371449635398431"]
        match = cf.fingerprint_column("card_num", amex)
        assert match is not None
        assert match.spec_id == "payment_card"

    def test_invalid_checksum_17_char_strings_do_not_match_vin(self):
        fake_vins = ["ABCDEFGH1JKLMNOPQ", "12345678901234567", "1HGCM82643A004352"]
        assert cf.fingerprint_column("vin_code", fake_vins) is None

    def test_bare_nine_digit_numbers_do_not_match_ssn(self):
        bare = ["123456789", "234567890", "345678901"]
        assert cf.fingerprint_column("ssn", bare) is None

    def test_one_stray_zip4_does_not_make_an_unnamed_column_zip_codes(self):
        ids = [str(n) for n in range(10001, 10040)]
        assert cf.fingerprint_column("item_id", [*ids, "10001-0001"]) is None
        assert cf.fingerprint_column("item_id", [*ids, *["10001-0001"] * 10]) is None


class TestPhoneWithoutAHeader:
    @pytest.mark.parametrize(
        "value",
        [
            "+15125550100",
            "+44 20 7946 0958",
            "(512) 555-0100",
            "(020) 7946 0958",
            "512-555-0100",
            "1-512-555-0100",
        ],
    )
    def test_a_full_number_is_recognisable_on_its_own(self, value):
        assert cf.is_full_phone(value)
        assert cf.pii_value_kind(value) == "phone number"

    @pytest.mark.parametrize(
        "value",
        [
            "2014-2015",
            "123-4567",
            "1 234 567",
            "(1 234 567)",
            "555-0100",
            "123-456-7890",
            "+1 234 567",
        ],
    )
    def test_a_loose_number_needs_a_phone_column(self, value):
        assert cf.is_phone(value)
        assert not cf.is_full_phone(value)
        assert cf.pii_value_kind(value) is None
        assert cf.pii_value_kind(value, column_name="work_phone") == "phone number"

    def test_a_version_column_holds_no_ip_addresses(self):
        assert cf.pii_value_kind("1.2.3.4") == "IP address"
        assert cf.pii_value_kind("1.2.3.4", column_name="client_ip") == "IP address"
        assert cf.pii_value_kind("1.2.3.4", column_name="app_version") is None


class TestPlaceholders:
    def test_null_markers_are_counted_apart_from_the_match_rate(self):
        values = ["a@example.org", "b@example.org"] * 9 + ["N/A", "-"]
        match = cf.fingerprint_column("email", values)
        assert (match.spec_id, match.match_rate) == ("email", 1.0)
        assert (match.sample_count, match.matched_count, match.placeholder_count) == (18, 18, 2)
        assert match.summary().endswith("100% of 18 values, 2 null markers ignored)")

    def test_na_is_namibia_in_a_country_column_and_missing_in_a_currency_column(self):
        country = cf.fingerprint_column("country", ["NA", "ZA", "BW", "NA"])
        assert (country.matched_count, country.placeholder_count) == (4, 0)
        currency = cf.fingerprint_column("currency", ["NA", "ZAR", "BWP", "NAD"])
        assert (currency.matched_count, currency.placeholder_count) == (3, 1)

    def test_other_text_still_lowers_the_match_rate(self):
        values = ["a@example.org", "b@example.org"] * 9 + ["call me", "see notes"]
        assert cf.fingerprint_column("email", values) is None

    def test_null_markers_do_not_count_towards_the_minimum_sample(self):
        assert cf.fingerprint_column("phone", ["512-555-0100", "N/A", "N/A", "N/A"]) is None


class TestCodesStoredAsNumbers:
    def test_zip_codes_that_lost_a_leading_zero_are_matched_and_counted(self):
        match = cf.fingerprint_column("zip", [55108, 29440, 1020, 23192, 7002, 501])
        assert match is None  # half have lost one: not most of the column
        match = cf.fingerprint_column("zip", [55108, 29440, 1020, 23192, 7002])
        assert (match.spec_id, match.match_rate, match.repaired_count) == ("us_zip", 1.0, 2)
        assert "2 damaged by storage as numbers" in match.summary()

    def test_a_column_that_kept_its_zeros_has_not_lost_any(self):
        values = ["02138", "10001", "78701", "94107", "1020"]
        assert cf.fingerprint_column("zip", values) is None

    def test_whole_number_floats_need_the_header(self):
        npis = [1234567893.0, 1003000126.0]
        assert cf.fingerprint_column("provider_npi", npis).repaired_count == 2
        assert cf.fingerprint_column("x", npis) is None

    def test_undamaged_columns_report_no_repair(self):
        match = cf.fingerprint_column("zip", ["78701", "10001", "94107"])
        assert (match.repaired_count, match.placeholder_count) == (0, 0)


class TestDatesTimesYearsAndPositions:
    def test_a_date_order_may_have_a_few_contradictions_but_not_many(self):
        us = ["12/31/2020"] * 40
        assert cf.fingerprint_column("d", [*us, "31/12/2020"]).spec_id == "mdy_date"
        assert cf.fingerprint_column("d", [*us, *["31/12/2020"] * 4]) is None

    def test_mostly_ambiguous_dates_are_settled_by_the_clear_ones(self):
        # 96% of these also fit month-first; the one clear value says otherwise.
        values = [*["01/02/2020"] * 24, "31/12/2020"]
        assert cf.fingerprint_column("d", values).spec_id == "dmy_date"

    @pytest.mark.parametrize(
        ("value", "mdy", "dmy"),
        [
            ("02/29/2020", True, False),
            ("02/29/2021", False, False),  # not a leap year
            ("29.02.2020", False, True),
            ("12.31.2020", False, False),  # dots are never month-first
            ("12/31-2020", False, False),  # one separator throughout
            ("12/31/20", False, False),
            ("03/04/2020", True, True),
            ("12/31/9999", True, False),
            ("4.7.3056", False, False),
        ],
    )
    def test_numeric_dates(self, value, mdy, dmy):
        assert (cf.is_mdy_date(value), cf.is_dmy_date(value)) == (mdy, dmy)
        for spec_id, expected in (("mdy_date", mdy), ("dmy_date", dmy)):
            assert cf._SPECS_BY_ID[spec_id].validator(value) is expected

    def test_a_date_is_not_a_phone_number_even_in_a_phone_like_column(self):
        # "cancelled" contains "cell".
        assert cf.pii_value_kind("12-31-2020", column_name="cancelled") is None
        assert cf.pii_value_kind("555-0100", column_name="cell") == "phone number"

    @pytest.mark.parametrize("value", ["24:00:00", "9:41:00", "12:60", "23:59:60", "09:41 AM"])
    def test_what_is_not_an_iso_time(self, value):
        assert not cf._SPECS_BY_ID["iso_time"].validator(value)

    def test_the_whole_rule_for_years_times_and_positions_is_the_regex(self):
        for spec_id in ("year", "iso_time", "latitude", "longitude"):
            assert cf._SPECS_BY_ID[spec_id].fully_expressed
        for spec_id in ("mdy_date", "dmy_date"):  # 02/30/2020 fits the regex
            assert not cf._SPECS_BY_ID[spec_id].fully_expressed

    @pytest.mark.parametrize(
        ("spec_id", "good", "bad"),
        [
            ("latitude", ["90", "-90.0", "0", "+12.5", "89.999"], ["90.1", "91", "-122.1", "1."]),
            ("longitude", ["180", "-180.00", "179.99", "7"], ["180.1", "181", "200", "007"]),
            ("year", ["1000", "1753", "2099"], ["0999", "2100", "20", "20201"]),
        ],
    )
    def test_ranges(self, spec_id, good, bad):
        spec = cf._SPECS_BY_ID[spec_id]
        assert all(spec.validator(v) for v in good)
        assert not any(spec.validator(v) for v in bad)


class TestShortYearsAndTimesAfterDates:
    @pytest.mark.parametrize(
        ("values", "expected"),
        [
            # A last part no day can have says the year is last.
            (["16/08/32", "16/09/33"], "dmy_short_date"),
            (["16/08/00", "16/09/00"], "dmy_short_date"),
            # More days than years: a season of matches.
            (["16/08/14", "17/08/14", "23/08/14"], "dmy_short_date"),
            # More "years" than "days": these read as 2016-08-14, 2016-08-15...
            (["16/08/14", "16/08/15", "17/08/23"], None),
        ],
    )
    def test_a_year_that_could_come_first(self, values, expected):
        match = cf.fingerprint_column("date", values)
        assert (match.spec_id if match else None) == expected

    @pytest.mark.parametrize(
        "time",
        ["14:30", "4:30", "14:30:05", "14:30:05.123", "2:30 PM", "02:30PM", "12:00:00 am"],
    )
    def test_times_after_a_date(self, time):
        for spec_id, day in (
            ("mdy_timestamp", "12/31/2020"),
            ("mdy_short_timestamp", "12/31/20"),
            ("dmy_timestamp", "31.12.2020"),
            ("dmy_short_timestamp", "31.12.20"),
            ("ymd_timestamp", "2020/12/31"),
        ):
            assert cf._SPECS_BY_ID[spec_id].validator(f"{day} {time}"), spec_id
            assert cf._SPECS_BY_ID[spec_id].validator(f"{day}, {time}"), spec_id

    @pytest.mark.parametrize("time", ["24:00", "14:60", "13:00 PM", "0:15 AM", "14", "14:30 Z"])
    def test_what_is_not_a_time_after_a_date(self, time):
        assert not cf._SPECS_BY_ID["mdy_timestamp"].validator(f"12/31/2020 {time}")

    def test_the_regex_and_the_check_agree_on_the_shape(self):
        # Whatever the check accepts, the regex a caller restates must accept.
        shapes = [
            f"{a}{sep}{b}{sep}{c}{time}"
            for sep in "/-."
            for a, b, c in (
                ("1", "2", "20"),
                ("01", "02", "2020"),
                ("12", "31", "1999"),
                ("31", "12", "99"),
                ("2020", "1", "31"),
            )
            for time in ("", " 9:05", " 09:05:59", ", 9:05 PM", " 23:05:01.5")
        ]
        ids = [
            s.spec_id
            for s in cf.UNIVERSAL_SPECS
            if s.spec_id[:4] in ("mdy_", "dmy_", "ymd_") and "_text_" not in s.spec_id
        ]
        assert len(ids) == 10
        for spec_id in ids:
            spec = cf._SPECS_BY_ID[spec_id]
            check = cf.CUSTOM_VALIDATORS[spec_id]
            accepted = [v for v in shapes if check(v)]
            assert accepted
            assert all(spec.validator(v) for v in accepted), spec_id

    def test_an_iso_timestamp_may_leave_out_the_seconds(self):
        check = cf._SPECS_BY_ID["iso_timestamp"].validator
        assert all(check(v) for v in ("2020-01-01 14:30", "2020-01-01T14:30Z"))
        assert not any(
            check(v) for v in ("2020-01-01 14", "2020-01-01 25:00", "2020-01-01 14:30.5")
        )


_MONTH_NAMES = {
    "Jan": "January", "Feb": "February", "Mar": "March", "Apr": "April", "May": "May",
    "Jun": "June", "Jul": "July", "Aug": "August", "Sep": "September", "Oct": "October",
    "Nov": "November", "Dec": "December",
}  # fmt: skip


class TestDatesWithMonthNames:
    @pytest.mark.parametrize(
        ("spec_id", "values"),
        [
            (
                "mdy_text_date",
                [
                    "August 14, 2020",
                    "Aug 14 2020",
                    "AUG. 14, 2020",
                    "Sept 3rd, 2020",
                    "Aug 14,2020",
                    "Fri Aug 14 2020",
                    "Friday, August 14, 2020",
                ],
            ),
            (
                "dmy_text_date",
                [
                    "14 August 2020",
                    "14-Aug-2020",
                    "14/AUG/2020",
                    "14AUG2020",
                    "1st May, 2020",
                    "Fri 14 Aug 2020",
                    "Friday, 14 August 2020",
                ],
            ),
            ("dmy_short_text_date", ["28-May-15", "1-JAN-99", "28 May 15", "29-Feb-00"]),
            (
                "rfc5322_timestamp",
                [
                    "Tue, 01 Jan 2013 00:00:00 GMT",
                    "1 Jan 2013 09:05 +0100",
                    "Tue, 1 Jan 2013 00:00:00 -0800 (PST)",
                ],
            ),
            (
                "ctime_timestamp",
                [
                    "Tue Jan  1 00:00:00 2013",
                    "Tue Jan 01 00:00:00 EST 2013",
                    "Wed Oct 10 20:19:24 +0000 2018",
                ],
            ),
            (
                "mdy_text_timestamp",
                [
                    "August 14, 2020 14:30",
                    "Aug 14, 2020, 2:30:05 PM",
                    "August 14, 2020 at 2:30 pm",
                    "Aug 14, 2020 2:30 PM EST",
                    "Fri Aug 14 2020 14:30:00 GMT+0200 (Central European Summer Time)",
                ],
            ),
            (
                "dmy_text_timestamp",
                ["14 Aug 2020 14:30", "14-AUG-2020 14:30:05", "14 Aug 2020 2:30 PM"],
            ),
            ("dmy_short_text_timestamp", ["28-May-15 14:30", "28-MAY-15 2:30:00 PM"]),
        ],
    )
    def test_each_way_of_writing_one_needs_no_column_name(self, spec_id, values):
        for value in values:
            match = cf.fingerprint_column("c1", [value] * 3)
            assert match is not None, value
            assert match.spec_id == spec_id, value

    @pytest.mark.parametrize(
        ("spec_id", "layout"),
        [
            ("mdy_text_date", "{month} {day}, 2021"),
            ("dmy_text_date", "{day} {month} 2021"),
            ("dmy_short_text_date", "{day}-{month}-21"),
            ("rfc5322_timestamp", "{day} {month} 2021 10:00:00 GMT"),
            ("ctime_timestamp", "{weekday} {month} {day} 10:00:00 2021"),
            ("mdy_text_timestamp", "{month} {day}, 2021 10:00"),
            ("dmy_text_timestamp", "{day} {month} 2021 10:00"),
            ("dmy_short_text_timestamp", "{day}-{month}-21 10:00"),
        ],
    )
    def test_every_day_of_a_year_and_no_other(self, spec_id, layout):
        fits = cf._SPECS_BY_ID[spec_id].validator
        for number, (short, long) in enumerate(_MONTH_NAMES.items(), 1):
            names = (
                {short} if spec_id in ("rfc5322_timestamp", "ctime_timestamp") else {short, long}
            )
            for day in range(1, 32):
                try:
                    weekday = date(2021, number, day).strftime("%a")
                except ValueError:
                    weekday = None
                for month in names:
                    value = layout.format(month=month, day=day, weekday=weekday or "Mon")
                    assert fits(value) is (weekday is not None), value

    @pytest.mark.parametrize(
        "value",
        [
            # A weekday the date does not have, and years no column of dates has.
            *("Thu Aug 14 2020", "Thursday, 14 August 2020", "Aug 14, 1066", "14 Aug 3020"),
            *("Thu, 01 Jan 2013 00:00:00 GMT", "Wed Jan 01 00:00:00 EST 2013"),
            # Part of a date, or more than one.
            *("May 2020", "Mar-64", "1939, May", "28-May", "May 28", "1 to 2 May 2020"),
            # Layouts that no rule covers.
            *("May 1 15", "15 May 1", "2015-May-28"),
            # Names that only start like a month.
            *("Mayor 1 2020", "Marchand 3, 2020", "Augusta 14, 2020", "7 Deck 2020"),
            *("Aug 14, 2020 13:30 PM", "Aug 14, 2020 24:00", "14 Aug 2020 at noon"),
        ],
    )
    def test_what_is_not_a_date_with_a_month_name(self, value):
        assert cf.fingerprint_column("date", [value] * 3) is None


class TestDatesWithoutSeparators:
    def test_every_day_of_a_leap_year_and_no_other(self):
        for spec_id, suffix in (("compact_date", ""), ("compact_timestamp", "143000")):
            fits = cf._SPECS_BY_ID[spec_id].validator
            for month in range(14):
                for day in range(33):
                    try:
                        real = bool(date(2020, month, day))
                    except ValueError:
                        real = False
                    assert fits(f"2020{month:02}{day:02}{suffix}") is real, (month, day)

    @pytest.mark.parametrize("year", ["1699", "2100", "1066", "0000"])
    def test_a_year_no_column_of_dates_has(self, year):
        assert cf.fingerprint_column("date", [f"{year}0101"] * 3) is None

    def test_without_a_date_like_name_three_dates_are_needed(self):
        dates = ["20201231", "20210105", "20210214"]
        assert cf.fingerprint_column("c1", dates).spec_id == "compact_date"
        assert cf.fingerprint_column("c1", dates[:2] * 5) is None
        assert cf.fingerprint_column("load_dt", dates[:1] * 5).spec_id == "compact_date"

    @pytest.mark.parametrize(
        "value",
        [
            *("20201231T143000", "20201231T1430Z", "20201231T143000.123+0100"),
            *("20201231T143000-05:00", "20201231T143000+01", "20201231 143000"),
            *("20201231 14:30", "20201231 14:30:00", "20201231-14:30:00.123"),
        ],
    )
    def test_a_time_that_shows_as_one_needs_no_column_name(self, value):
        match = cf.fingerprint_column("c1", [value] * 3)
        if value == "20201231 143000":
            assert match is None
            match = cf.fingerprint_column("created", [value] * 3)
        assert match is not None
        assert match.spec_id == "compact_timestamp"

    @pytest.mark.parametrize("values", [["20201231143000"] * 3, ["202012311430"] * 3])
    def test_digits_alone_need_a_name_that_suggests_a_time(self, values):
        assert cf.fingerprint_column("c1", values) is None
        assert cf.fingerprint_column("created_at", values).spec_id == "compact_timestamp"

    def test_a_date_and_a_counter_is_not_a_timestamp(self):
        for one, two in (("0001", "0002"), ("000001", "000002")):
            values = [f"20201231{one}", f"20201231{two}", f"20210105{one}"]
            assert cf.fingerprint_column("batch_date", values) is None
            # Another hour shows that these are times.
            later = [*values, f"2021010509{one[2:]}"]
            assert cf.fingerprint_column("batch_date", later).spec_id == "compact_timestamp"

    @pytest.mark.parametrize("clock", ["000000", "000500"])
    def test_midnight_and_a_nightly_job_are_times(self, clock):
        values = [f"20201231{clock}", f"20210101{clock}"]
        assert cf.fingerprint_column("load_ts", values).spec_id == "compact_timestamp"

    @pytest.mark.parametrize(
        "value",
        [
            *("20200101TEXT", "20201231:junk", "20201231T", "20201231-0001", "20201231-1430"),
            *("20201231T2500", "20201231T1460", "202012311", "2020123114", "x20201231"),
        ],
    )
    def test_a_date_followed_by_something_else(self, value):
        for name in ("c1", "date"):
            assert cf.fingerprint_column(name, [value] * 3) is None

    def test_zeros_are_null_markers_here_and_nowhere_else(self):
        dates = ["20201231", "20210105", "20210214"]
        for zero in ("0", "00000000", "0.0"):
            match = cf.fingerprint_column("order_date", [*dates, *[zero] * 7])
            assert match is not None, zero
            assert (match.spec_id, match.placeholder_count) == ("compact_date", 7)
            assert (match.matched_count, match.sample_count) == (3, 3)
        for zero in ("0", "00000000000000"):
            match = cf.fingerprint_column("changed_at", ["20201231143000"] * 2 + [zero] * 7)
            assert match is not None, zero
            assert (match.spec_id, match.placeholder_count) == ("compact_timestamp", 7)
        assert cf.fingerprint_column("order_date", ["00000000"] * 9) is None
        assert cf.fingerprint_column("year", ["2020", "2021", *["0"] * 7]) is None

    def test_the_check_without_a_header_never_accepts_more(self):
        for spec in cf.UNIVERSAL_SPECS:
            if spec.validator_without_header is None or spec.regex is None:
                continue
            for value in ("20200101TEXT", "20201231:junk", "31.12.20", "1/2/20", "09:41", "x:"):
                assert spec.validator(value) or not spec.validator_without_header(value)


class TestYamlRegistryLoader:
    def test_registry_loads_and_has_unique_ids(self):
        specs = cf.load_fingerprint_specs()
        assert len(specs) >= 44
        ids = [s.spec_id for s in specs]
        assert len(ids) == len(set(ids))
        assert "isin" in ids
        assert "cusip" in ids
        assert "orcid" in ids
        assert "cas_rn" in ids

    @pytest.mark.parametrize(
        "bad_entry",
        [
            {
                "id": "bad_tier",
                "label": "X",
                "standard": "S",
                "tier": "bogus",
                "regex": "^a$",
            },
            {
                "id": "bad_pii",
                "label": "X",
                "standard": "S",
                "tier": "checksum",
                "pii": "mega",
                "regex": "^a$",
            },
            {
                "id": "bad_hook",
                "label": "X",
                "standard": "S",
                "tier": "checksum",
                "validator": "checksum:does_not_exist",
            },
            {
                "id": "bad_dict",
                "label": "X",
                "standard": "S",
                "tier": "dictionary",
                "validator": "dict:missing_dict",
            },
            {
                "id": "bad_slice_dict",
                "label": "X",
                "standard": "S",
                "tier": "prior_required",
                "validator": "slice_dict:0:2:missing_dict",
            },
            {
                "id": "bad_evidence",
                "label": "X",
                "standard": "S",
                "tier": "prior_required",
                "regex": "^a$",
                "column_evidence": "nonexistent_evidence",
            },
            {
                "id": "bad_repair",
                "label": "X",
                "standard": "S",
                "tier": "prior_required",
                "regex": "^a$",
                "column_repair": "nonexistent_repair",
            },
            {
                "id": "bad_column_check",
                "label": "X",
                "standard": "S",
                "tier": "checksum",
                "regex": "^a$",
                "column_check": "nonexistent_check",
            },
            {
                "id": "bad_strict_validator",
                "label": "X",
                "standard": "S",
                "tier": "checksum",
                "regex": "^a$",
                "validator_without_header": "func:does_not_exist",
            },
            {
                "id": "bad_preprocess",
                "label": "X",
                "standard": "S",
                "tier": "checksum",
                "preprocess": ["magic_op"],
                "regex": "^a$",
            },
            {
                "id": "empty_rule",
                "label": "X",
                "standard": "S",
                "tier": "checksum",
            },
        ],
    )
    def test_compile_spec_fails_loudly_on_invalid_yaml_entries(self, bad_entry):
        with pytest.raises(RuntimeError):
            cf._compile_spec(bad_entry, {})
