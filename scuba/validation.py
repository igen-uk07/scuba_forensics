"""
scuba.validation — Validation metrics against a ground_truth.json baseline
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Set

from scuba.models import NormalizedEvent
from scuba.utils import parse_utc


def load_ground_truth(path: str) -> List[Dict[str, Any]]:
    """Load ground truth stages from a JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        return data.get("stages", data.get("entries", []))
    if isinstance(data, list):
        return data
    return []


def evaluate_against_ground_truth(
    predicted_events: List[NormalizedEvent],
    ground_truth_stages: List[Dict[str, Any]],
    time_tolerance_secs: int = 60,
) -> Dict[str, Any]:
    """Compute precision, recall, and F1 of predicted events against ground truth.

    A ground-truth stage is matched (True Positive) if at least one predicted
    event shares its domain or IP (or event_type when no network indicator is set)
    and has a timestamp within *time_tolerance_secs*.

    Precision is computed over the *unique* indicator-matched events in the
    predicted set (or stage-level if predicted_events is already filtered), while
    also reporting raw event counts.
    """
    matched_stages: List[str] = []
    missed_stages: List[str] = []
    matched_pred_indices: Set[int] = set()
    gt_domains: Set[str] = set()
    gt_ips: Set[str] = set()

    for idx, stage in enumerate(ground_truth_stages):
        stage_name = stage.get("stage") or f"stage_{idx}"
        gt_ts = parse_utc(stage.get("timestamp_utc") or stage.get("timestamp"))
        gt_dom = (stage.get("domain") or "").lower()
        gt_ip = (stage.get("ip") or "").lower()
        gt_etype = (stage.get("event_type") or "").upper()
        if gt_dom:
            gt_domains.add(gt_dom)
        if gt_ip:
            gt_ips.add(gt_ip)

        stage_matched = False
        for p_idx, ev in enumerate(predicted_events):
            ev_dom = (ev.domain or "").lower()
            ev_ip = (ev.ip or "").lower()
            ev_etype = (ev.event_type or "").upper()

            indicator_match = False
            if gt_dom and ev_dom == gt_dom:
                indicator_match = True
            elif gt_ip and ev_ip == gt_ip:
                indicator_match = True
            elif not gt_dom and not gt_ip and gt_etype and ev_etype == gt_etype:
                indicator_match = True

            if not indicator_match:
                continue

            if gt_ts is not None and ev.timestamp_utc is not None:
                delta = abs((ev.timestamp_utc - gt_ts).total_seconds())
                if delta > time_tolerance_secs:
                    continue

            stage_matched = True
            matched_pred_indices.add(p_idx)

        if stage_matched:
            matched_stages.append(stage_name)
        else:
            missed_stages.append(stage_name)

    # Also count repeated/follow-on events (e.g. periodic C2 beacons) that share
    # an exact ground-truth malicious domain or IP as True Positives for precision.
    for p_idx, ev in enumerate(predicted_events):
        if p_idx in matched_pred_indices:
            continue
        ev_dom = (ev.domain or "").lower()
        ev_ip = (ev.ip or "").lower()
        if (ev_dom and ev_dom in gt_domains) or (ev_ip and ev_ip in gt_ips):
            matched_pred_indices.add(p_idx)

    tp_stages = len(matched_stages)
    total_gt = len(ground_truth_stages)
    tp_events = len(matched_pred_indices)
    total_pred = len(predicted_events)

    recall = round(tp_stages / total_gt, 4) if total_gt > 0 else 0.0
    precision = round(tp_events / total_pred, 4) if total_pred > 0 else 0.0
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "true_positive_stages": tp_stages,
        "total_ground_truth_stages": total_gt,
        "matched_predicted_events": tp_events,
        "total_predicted_events": total_pred,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "matched_stages": matched_stages,
        "missed_stages": missed_stages,
    }


def run_all_validations(root_dir: str | None = None, time_tolerance_secs: int = 60) -> Dict[str, Any]:
    """Run validation across bundled demo + all unseen scenarios under artifacts/scenarios/."""
    import os
    from scuba.parsers import ChromeParser, DnsParser, NetworkParser, SystemParser
    from scuba.pipeline import run_analysis

    if root_dir is None:
        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    scenarios = []
    # 1. Bundled demo scenario
    demo_dir = os.path.join(root_dir, "artifacts", "demo")
    if not os.path.isdir(demo_dir):
        demo_dir = os.path.join(root_dir, "demo_prototype", "sample_artifacts")
    demo_gt = os.path.join(root_dir, "ground_truth.json")
    if os.path.isdir(demo_dir) and os.path.isfile(demo_gt):
        scenarios.append(("demo_phishing", demo_dir, demo_gt, False))

    # 2. Unseen scenarios under artifacts/scenarios/
    scen_root = os.path.join(root_dir, "artifacts", "scenarios")
    if os.path.isdir(scen_root):
        for name in sorted(os.listdir(scen_root)):
            sdir = os.path.join(scen_root, name)
            if not os.path.isdir(sdir):
                continue
            gt_files = [f for f in os.listdir(sdir) if f.startswith("ground_truth") and f.endswith(".json")]
            if not gt_files:
                continue
            gt_path = os.path.join(sdir, gt_files[0])
            stages = load_ground_truth(gt_path)
            is_negative = len(stages) == 0
            scenarios.append((name, sdir, gt_path, is_negative))

    results: List[Dict[str, Any]] = []
    all_passed = True

    for name, sdir, gt_path, is_negative in scenarios:
        evs = []
        for fname, cls in (
            ("browser_history.json", ChromeParser),
            ("dns_logs.json", DnsParser),
            ("network_logs.json", NetworkParser),
            ("system_logs.json", SystemParser),
        ):
            fpath = os.path.join(sdir, fname)
            if os.path.isfile(fpath):
                evs.extend(cls().parse(fpath))

        res = run_analysis(evs, mode="demo")
        stages = load_ground_truth(gt_path)
        if is_negative:
            chain_len = len(res.attack_chain)
            crit_count = res.stats["critical_flags"]
            passed = chain_len == 0 and crit_count == 0
            if not passed:
                all_passed = False
            results.append({
                "scenario": name,
                "type": "negative_control",
                "true_positive_stages": 0,
                "total_ground_truth_stages": 0,
                "attack_chain_events": chain_len,
                "critical_flags": crit_count,
                "recall": 1.0 if passed else 0.0,
                "precision": 1.0 if passed else 0.0,
                "f1": 1.0 if passed else 0.0,
                "passed": passed,
            })
        else:
            metrics = evaluate_against_ground_truth(res.attack_chain, stages, time_tolerance_secs=time_tolerance_secs)
            passed = metrics["recall"] >= 0.85
            if not passed:
                all_passed = False
            metrics["scenario"] = name
            metrics["type"] = "attack"
            metrics["passed"] = passed
            results.append(metrics)

    return {"all_passed": all_passed, "scenarios": results}
