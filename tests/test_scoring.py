import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scoring import scorer


def _verdict(score, monkeypatch, thresholds):
    monkeypatch.setattr(scorer, "_load_config", lambda: {"thresholds": thresholds, "scores": {}})
    anomalies = [{"type": "X", "score": score}] if score else []
    empty = {"anomalies": anomalies, "attachments": []}
    return scorer.compute_score(empty, {"anomalies": []}, {"attachments": []}, {"anomalies": []})["verdict"]


def test_verdict_bands(monkeypatch):
    t = {"likely_malicious_min": 30, "malicious_min": 60}
    assert [_verdict(s, monkeypatch, t) for s in (0, 1, 29, 30, 59, 60, 100)] == [
        "BENIGN", "SUSPICIOUS", "SUSPICIOUS", "LIKELY_MALICIOUS", "LIKELY_MALICIOUS", "MALICIOUS", "MALICIOUS"]


def test_legacy_threshold_names_still_work(monkeypatch):
    t = {"suspicious": 30, "likely_malicious": 60}
    assert [_verdict(s, monkeypatch, t) for s in (29, 30, 60)] == [
        "SUSPICIOUS", "LIKELY_MALICIOUS", "MALICIOUS"]


def test_report_has_no_external_font_and_english_lang():
    from output import report_html
    src = open(report_html.__file__, encoding="utf-8").read()
    assert "googleapis" not in src and "gstatic" not in src
    assert '<html lang="en">' in src
