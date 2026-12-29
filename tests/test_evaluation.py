"""Evaluation test against the manually labeled tiny corpus.

Verifies exact expected vs observed counts, true positives, false negatives, and
the instructive local-shadowing false-positive risk documented in the README.
"""

from __future__ import annotations

import json
from pathlib import Path

from upgrade_atlas.db import connect_db, get_removal_map, load_reviewed_seed
from upgrade_atlas.scanner import scan_path

CORPUS_DIR = Path(__file__).parent / "fixtures" / "labeled_corpus"


def test_labeled_corpus_evaluation_metrics() -> None:
    manifest = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
    expected_tp = {
        (item["file"], item["line"], item["module"])
        for item in manifest["expected_true_stdlib_removals"]
    }
    expected_fp_risk = {
        (item["file"], item["line"], item["module"])
        for item in manifest["instructive_false_positive_risks"]
    }

    conn = connect_db(":memory:")
    try:
        load_reviewed_seed(conn)
        catalog = get_removal_map(conn)
    finally:
        conn.close()

    result = scan_path(CORPUS_DIR, catalog)
    assert result.files_scanned == 10
    observed_all = {(f.file, f.line, f.module) for f in result.findings}
    observed_high = {(f.file, f.line, f.module) for f in result.findings if f.confidence == "high"}

    # Overall (high + medium): 6 true positives, 1 instructive local-shadowing false positive, 0 false negatives.
    true_positives = observed_all & expected_tp
    false_positives = observed_all - expected_tp
    false_negatives = expected_tp - observed_all

    assert len(expected_tp) == 6
    assert len(observed_all) == 7
    assert len(true_positives) == 6
    assert false_positives == expected_fp_risk
    assert len(false_negatives) == 0

    # High-confidence only eliminates the shadowed local import (6/6 precision, 6/6 recall on this corpus).
    assert observed_high == expected_tp

    # All expected warnings (local_shadowing, syntax_error, dynamic_import) are emitted.
    observed_warnings = {(w.file, w.kind) for w in result.warnings}
    for exp_w in manifest["expected_warnings"]:
        assert (exp_w["file"], exp_w["kind"]) in observed_warnings
