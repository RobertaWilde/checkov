from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from checkov.common.output.deterministic import (
    ConclusionConflictError,
    ResultTriple,
    TripleConflict,
    compare_scan_files,
    compare_scans,
    main as deterministic_diff_main,
    merge_scan_chunks,
    normalize_findings,
    normalize_report,
)
from checkov.common.models.enums import ParallelizationType
from checkov.common.parallelizer.parallel_runner import ParallelRunner


def make_record(
    resource: str,
    policy_id: str,
    conclusion: str = "FAILED",
    *,
    file_path: str = "main.tf",
    line_range: list[int] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "resource": resource,
        "check_id": policy_id,
        "check_name": f"Policy {policy_id}",
        "check_result": {"result": conclusion},
        "file_path": file_path,
        "file_line_range": line_range or [1, 2],
        "code_block": [[1, f'resource "{resource}" {{}}']],
    }
    record.update(extra)
    return record


def triple_keys(scan: Any) -> list[tuple[str, str, str]]:
    return [(triple.resource, triple.policy_id, triple.conclusion) for triple in scan.triples]


def test_resource_policy_conclusion_triple_has_stable_order() -> None:
    records = [
        make_record("resource-b", "CKV_AWS_9", "FAILED"),
        make_record("resource-a", "CKV_AWS_2", "PASSED"),
        make_record("resource-a", "CKV_AWS_1", "FAILED"),
        make_record("resource-a", "CKV_AWS_1", "SKIPPED"),
        make_record("resource-a", "CKV_AWS_1", "PASSED"),
    ]

    scan = normalize_findings(records)
    expected = sorted(
        [
            ResultTriple("resource-b", "CKV_AWS_9", "FAILED"),
            ResultTriple("resource-a", "CKV_AWS_2", "PASSED"),
            ResultTriple("resource-a", "CKV_AWS_1", "FAILED"),
            ResultTriple("resource-a", "CKV_AWS_1", "SKIPPED"),
            ResultTriple("resource-a", "CKV_AWS_1", "PASSED"),
        ],
        key=lambda triple: (triple.resource, triple.policy_id, triple.conclusion),
    )

    assert scan.triples == expected
    assert triple_keys(scan) == [
        ("resource-a", "CKV_AWS_1", "FAILED"),
        ("resource-a", "CKV_AWS_1", "PASSED"),
        ("resource-a", "CKV_AWS_1", "SKIPPED"),
        ("resource-a", "CKV_AWS_2", "PASSED"),
        ("resource-b", "CKV_AWS_9", "FAILED"),
    ]
    assert all(triple_keys(scan)[index] <= triple_keys(scan)[index + 1] for index in range(len(triple_keys(scan)) - 1))


def test_same_resource_multiple_policies_are_ordered_by_policy_id() -> None:
    records = [make_record("shared-resource", f"CKV_AWS_{index:02d}", "FAILED") for index in range(9, -1, -1)]

    scan = normalize_findings(records)

    assert [triple.policy_id for triple in scan.triples] == [f"CKV_AWS_{index:02d}" for index in range(10)]
    assert {triple.resource for triple in scan.triples} == {"shared-resource"}


def test_skipped_policy_is_preserved_in_normalized_output() -> None:
    skipped = make_record(
        "bucket.example",
        "CKV_AWS_18",
        "SKIPPED",
        check_result={"result": "SKIPPED", "suppress_comment": "suppressed in code"},
    )

    scan = normalize_findings([skipped])

    assert len(scan.findings) == 1
    assert scan.triples[0] == ResultTriple("bucket.example", "CKV_AWS_18", "SKIPPED")
    assert scan.findings[0].data["check_result"]["suppress_comment"] == "suppressed in code"


def test_normalize_report_rebuilds_categories_in_triple_order() -> None:
    class FakeReport:
        def __init__(self) -> None:
            self.passed_checks = [make_record("r", "CKV_2", "PASSED")]
            self.failed_checks = [
                make_record("r", "CKV_9", "FAILED"),
                make_record("r", "CKV_1", "FAILED"),
            ]
            self.skipped_checks = [make_record("r", "CKV_3", "SKIPPED")]
            self.parsing_errors = ["second-error", "first-error", "second-error"]

    report = FakeReport()
    result = normalize_report(report)

    assert [record["check_id"] for record in report.failed_checks] == ["CKV_1", "CKV_9"]
    assert [record["check_id"] for record in report.passed_checks] == ["CKV_2"]
    assert [record["check_id"] for record in report.skipped_checks] == ["CKV_3"]
    assert report.parsing_errors == ["first-error", "second-error"]
    assert triple_keys(result) == [
        ("r", "CKV_1", "FAILED"),
        ("r", "CKV_2", "PASSED"),
        ("r", "CKV_3", "SKIPPED"),
        ("r", "CKV_9", "FAILED"),
    ]


def test_concurrent_chunk_merge_is_order_independent_and_deduplicates() -> None:
    first = make_record("r1", "CKV_1", "PASSED")
    second = make_record("r1", "CKV_2", "FAILED")
    third = make_record("r2", "CKV_1", "SKIPPED")
    fourth = make_record("r3", "CKV_9", "FAILED")

    arrival_order_one = [
        [first, second, dict(first)],
        [third, dict(second), fourth],
        [dict(third)],
    ]
    arrival_order_two = [
        [dict(third), third],
        [fourth, dict(second)],
        [dict(first), first, second],
    ]

    scan_one = merge_scan_chunks(arrival_order_one)
    scan_two = merge_scan_chunks(arrival_order_two)

    assert scan_one.duplicates_removed == 3
    assert scan_two.duplicates_removed == 3
    assert triple_keys(scan_one) == triple_keys(scan_two)
    assert [finding.fingerprint for finding in scan_one.findings] == [
        finding.fingerprint for finding in scan_two.findings
    ]
    assert scan_one.to_snapshot() == scan_two.to_snapshot()
    assert triple_keys(scan_one) == [
        ("r1", "CKV_1", "PASSED"),
        ("r1", "CKV_2", "FAILED"),
        ("r2", "CKV_1", "SKIPPED"),
        ("r3", "CKV_9", "FAILED"),
    ]


def test_parallel_runner_chunks_merge_to_same_deterministic_scan() -> None:
    def worker(shard_index: int) -> list[dict[str, Any]]:
        return [make_record(f"resource-{shard_index}-{offset}", f"CKV_AWS_{offset}", "FAILED") for offset in range(5)]

    runner = ParallelRunner(workers_number=2, parallelization_type=ParallelizationType.NONE)
    chunks = list(runner.run_function(worker, [0, 1, 2, 3]))

    merged = merge_scan_chunks(chunks)
    direct = normalize_findings([record for chunk in chunks for record in chunk])

    assert len(merged.findings) == 20
    assert merged.triples == direct.triples
    assert [finding.fingerprint for finding in merged.findings] == [finding.fingerprint for finding in direct.findings]


def test_multiple_reports_in_different_order_normalize_to_same_scan() -> None:
    terraform_report = {
        "check_type": "terraform",
        "results": {"failed_checks": [make_record("tf-resource", "CKV_TF_1", "FAILED")]},
    }
    cloudformation_report = {
        "check_type": "cloudformation",
        "results": {"failed_checks": [make_record("cfn-resource", "CKV_CFN_1", "FAILED")]},
    }

    first_order = normalize_findings([terraform_report, cloudformation_report])
    second_order = normalize_findings([cloudformation_report, terraform_report])

    assert triple_keys(first_order) == triple_keys(second_order)
    assert [finding.fingerprint for finding in first_order.findings] == [
        finding.fingerprint for finding in second_order.findings
    ]
    assert triple_keys(first_order) == [
        ("cfn-resource", "CKV_CFN_1", "FAILED"),
        ("tf-resource", "CKV_TF_1", "FAILED"),
    ]


def test_conclusion_conflict_is_detected_kept_or_resolved_conservatively() -> None:
    conflicting = [
        make_record("shared-resource", "CKV_1", "PASSED", line_range=[1, 1]),
        make_record("shared-resource", "CKV_1", "FAILED", line_range=[2, 2]),
    ]

    kept = normalize_findings(conflicting, conflict_policy="keep_all")
    assert kept.conflicts == [
        TripleConflict(
            "shared-resource",
            "CKV_1",
            ("FAILED", "PASSED"),
            {"FAILED": 1, "PASSED": 1},
        )
    ]
    assert triple_keys(kept) == [
        ("shared-resource", "CKV_1", "FAILED"),
        ("shared-resource", "CKV_1", "PASSED"),
    ]

    conservative = normalize_findings(conflicting, conflict_policy="conservative")
    assert triple_keys(conservative) == [("shared-resource", "CKV_1", "FAILED")]
    assert conservative.conflicts[0].conclusions == ("FAILED", "PASSED")

    with pytest.raises(ConclusionConflictError) as exc_info:
        normalize_findings(conflicting, conflict_policy="fail")
    assert exc_info.value.conflicts[0].policy_id == "CKV_1"


def test_diff_reports_conclusion_change_for_same_resource_policy() -> None:
    old_scan = [make_record("shared-resource", "CKV_1", "PASSED")]
    new_scan = [make_record("shared-resource", "CKV_1", "FAILED")]

    diff = compare_scans(old_scan, new_scan)

    assert diff.identical is False
    assert diff.summary() == {"added": 0, "removed": 0, "changed": 1, "unchanged": 0, "conflicts": 0}
    assert len(diff.changed) == 1
    entry = diff.changed[0]
    assert entry.key == ("shared-resource", "CKV_1")
    assert entry.details["reasons"] == ["conclusion_changed"]
    assert entry.old is not None and entry.old.triple.conclusion == "PASSED"
    assert entry.new is not None and entry.new.triple.conclusion == "FAILED"


def test_diff_supports_checkov_json_report_shapes_and_cli_gate(tmp_path: Path) -> None:
    old_report = [
        {
            "check_type": "terraform",
            "results": {
                "passed_checks": [make_record("r1", "CKV_1", "PASSED")],
                "failed_checks": [make_record("r2", "CKV_2", "FAILED")],
                "skipped_checks": [make_record("r3", "CKV_3", "SKIPPED")],
                "parsing_errors": [],
            },
            "summary": {"passed": 1, "failed": 1, "skipped": 1},
        }
    ]
    new_report = json.loads(json.dumps(old_report))
    new_report[0]["results"]["passed_checks"][0]["check_result"]["result"] = "FAILED"
    new_report[0]["results"]["failed_checks"].append(make_record("r4", "CKV_4", "FAILED"))

    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    diff_path = tmp_path / "diff.json"
    old_path.write_text(json.dumps(old_report), encoding="utf-8")
    new_path.write_text(json.dumps(new_report), encoding="utf-8")

    diff = compare_scan_files(old_path, new_path)
    assert diff.summary()["changed"] == 1
    assert diff.summary()["added"] == 1
    assert diff.summary()["unchanged"] == 2

    exit_code = deterministic_diff_main([str(old_path), str(new_path), "--format", "json", "--output", str(diff_path)])
    assert exit_code == 1
    written_diff = json.loads(diff_path.read_text(encoding="utf-8"))
    assert written_diff["identical"] is False
    assert written_diff["summary"]["added"] == 1

    identical_exit_code = deterministic_diff_main([str(old_path), str(old_path), "--format", "json"])
    assert identical_exit_code == 0

    snapshot_path = tmp_path / "snapshot.json"
    normalize_exit_code = deterministic_diff_main(["--normalize", str(old_path), "--output", str(snapshot_path)])
    assert normalize_exit_code == 0
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert snapshot["schema_version"] == "checkov-deterministic-result/1"
    assert [finding["conclusion"] for finding in snapshot["findings"]] == ["PASSED", "FAILED", "SKIPPED"]


def test_100k_resources_two_scans_are_item_by_item_identical() -> None:
    resource_count = 100_000

    def build_scan_records() -> list[dict[str, Any]]:
        return [
            make_record(
                f"aws_s3_bucket.resource_{index:06d}",
                f"CKV_AWS_{1000 + (index % 10)}",
                ("FAILED", "PASSED", "SKIPPED")[index % 3],
                file_path=f"terraform/module_{index % 100}.tf",
                line_range=[index % 500 + 1, index % 500 + 10],
                check_name="Large deterministic scan",
            )
            for index in range(resource_count)
        ]

    first_records = build_scan_records()
    second_records = list(reversed(first_records))
    chunks = [second_records[index : index + 2_500] for index in range(0, resource_count, 2_500)]

    started = time.perf_counter()
    first_scan = normalize_findings(first_records)
    second_scan = merge_scan_chunks(chunks)
    elapsed = time.perf_counter() - started

    assert len(first_scan.findings) == resource_count
    assert len(second_scan.findings) == resource_count
    assert first_scan.triples == second_scan.triples
    assert [finding.fingerprint for finding in first_scan.findings] == [
        finding.fingerprint for finding in second_scan.findings
    ]
    assert [triple for triple in first_scan.triples] == sorted(first_scan.triples)
    assert elapsed < 30.0
