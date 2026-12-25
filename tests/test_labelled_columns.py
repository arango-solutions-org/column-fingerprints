"""Labelled columns: precision and recall, checked on every change.

``labelled_columns.yaml`` holds invented values and always runs. ``bird_labels.yaml``
holds labels only, and is checked against the real BIRD databases when
``COLUMN_FINGERPRINTS_BIRD_DIR`` says where they are (several seconds, 4 processes).
"""

from __future__ import annotations

import os
import sqlite3
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import pytest
import yaml

import column_fingerprints as cf

DATA = Path(__file__).parent / "data"
COLUMNS: list[dict[str, Any]] = yaml.safe_load((DATA / "labelled_columns.yaml").read_text())
BIRD_DIR = os.environ.get("COLUMN_FINGERPRINTS_BIRD_DIR")
ROWS_PER_TABLE = 2000


@pytest.mark.parametrize(
    "case", COLUMNS, ids=[f"{c['column']}-{c['expect']}-{i}" for i, c in enumerate(COLUMNS)]
)
def test_a_labelled_column_gets_its_type(case: dict[str, Any]) -> None:
    values = case["values"] * case.get("repeat", 1)
    match = cf.fingerprint_column(case["column"], values, table_name=case.get("table"))
    assert (match.spec_id if match else None) == case["expect"]


def _types_in(database: Path) -> dict[str, str]:
    """``table.column`` to type, for every column of one database that gets one."""
    con = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    con.text_factory = lambda raw: raw.decode("utf-8", "replace")
    found: dict[str, str] = {}
    tables = "select name from sqlite_master where type='table' and name not like 'sqlite_%'"
    for (table,) in con.execute(tables).fetchall():
        cursor = con.execute(f'select * from "{table}" limit {ROWS_PER_TABLE}')
        names = [column[0] for column in cursor.description]
        rows = cursor.fetchall()
        for i, name in enumerate(names):
            match = cf.fingerprint_column(name, [row[i] for row in rows], table_name=table)
            if match:
                found[f"{table}.{name}"] = match.spec_id
    con.close()
    return found


@pytest.mark.skipif(not BIRD_DIR, reason="COLUMN_FINGERPRINTS_BIRD_DIR is not set")
def test_the_bird_columns_get_their_types() -> None:
    labels: dict[str, dict[str, str]] = yaml.safe_load((DATA / "bird_labels.yaml").read_text())
    paths = [Path(str(BIRD_DIR)) / name / f"{name}.sqlite" for name in labels]
    assert [str(p) for p in paths if not p.is_file()] == []
    with ProcessPoolExecutor(4) as pool:
        found = dict(zip(labels, pool.map(_types_in, paths), strict=True))
    wrong = {
        f"{db}.{column}": f"expected {labels[db].get(column)}, got {found[db].get(column)}"
        for db in labels
        for column in labels[db].keys() | found[db].keys()
        if labels[db].get(column) != found[db].get(column)
    }
    assert wrong == {}
