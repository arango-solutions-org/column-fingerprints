"""Recognise standard identifiers, codes and formats from a column's values.

Entry points:

* :func:`fingerprint_column` names the standard type a column holds (an IBAN,
  an ISO 3166 country code, a UUID, ...) from a sample of its values and its
  name, or returns ``None``.
* :func:`pii_value_kind` labels one value as personal data, or returns ``None``.
* :func:`spec_by_id` returns the rule behind a match, with its regex,
  preprocessing and code list, for callers that restate it (a SHACL shape, a
  database CHECK). ``fully_expressed`` says whether those are the whole rule; the
  regex means the same in Python and in XPath (SHACL's ``sh:pattern``).

The single-value validators (``is_iban``, ``is_vin``, ...) are in
:mod:`column_fingerprints.core`.
"""

from __future__ import annotations

from column_fingerprints.core import (
    CHECKSUM_VALIDATORS,
    COLUMN_CHECK_HOOKS,
    COLUMN_EVIDENCE_HOOKS,
    COLUMN_REPAIR_HOOKS,
    CUSTOM_VALIDATORS,
    DICTIONARIES,
    PLACEHOLDERS,
    UNIVERSAL_SPECS,
    FingerprintMatch,
    FingerprintSpec,
    PiiLevel,
    Tier,
    fingerprint_column,
    header_tokens,
    load_fingerprint_specs,
    luhn_ok,
    mod97_ok,
    pii_value_kind,
    portable_regex_problem,
    spec_by_id,
)

__version__ = "0.7.0"

__all__ = [
    "CHECKSUM_VALIDATORS",
    "COLUMN_CHECK_HOOKS",
    "COLUMN_EVIDENCE_HOOKS",
    "COLUMN_REPAIR_HOOKS",
    "CUSTOM_VALIDATORS",
    "DICTIONARIES",
    "PLACEHOLDERS",
    "UNIVERSAL_SPECS",
    "FingerprintMatch",
    "FingerprintSpec",
    "PiiLevel",
    "Tier",
    "__version__",
    "fingerprint_column",
    "header_tokens",
    "load_fingerprint_specs",
    "luhn_ok",
    "mod97_ok",
    "pii_value_kind",
    "portable_regex_problem",
    "spec_by_id",
]
