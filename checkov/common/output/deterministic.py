from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Literal

SCHEMA_VERSION = "checkov-deterministic-result/1"
DIFF_SCHEMA_VERSION = "checkov-deterministic-diff/1"

CONCLUSION_PRECEDENCE = {
    "FAILED": 0,
    "UNKNOWN": 1,
    "SKIPPED": 2,
    "PASSED": 3,
}
CONCLUSION_ALIASES = {
    "PASS": "PASSED",
    "PASSED_CHECK": "PASSED",
    "FAIL": "FAILED",
    "FAILURE": "FAILED",
    "ERROR": "FAILED",
    "SKIP": "SKIPPED",
    "SKIPPED_CHECK": "SKIPPED",
    "IGNORED": "SKIPPED",
    "NONE": "UNKNOWN",
}

ConflictPolicy = Literal["keep_all", "conservative", "fail"]
DiffFormat = Literal["text", "json"]


class DeterministicResultError(ValueError):
    """Base class for deterministic result normalization errors."""


class ConclusionConflictError(DeterministicResultError):
    """Raised when one resource-policy pair has incompatible conclusions."""

    def __init__(self, conflicts: list[TripleConflict]) -> None:
        self.conflicts = conflicts
        first = conflicts[0] if conflicts else None
        location = f"{first.resource} / {first.policy_id}" if first else "unknown"
        conclusions = ", ".join(first.conclusions) if first else ""
        super().__init__(
            f"Conflicting conclusions for {len(conflicts)} resource-policy pair(s); "
            f"first conflict: {location} -> {conclusions}"
        )


class ConflictPolicyName(str, Enum):
    KEEP_ALL = "keep_all"
    CONSERVATIVE = "conservative"
    FAIL = "fail"


@dataclass(frozen=True, order=True)
class ResultTriple:
    """Stable identity of one scan conclusion.

    The fields are intentionally ordered as resource, policy, conclusion. Sorting
    tuples of this type gives the required deterministic ordering before output.
    """

    resource: str
    policy_id: str
    conclusion: str

    @property
    def policy(self) -> str:
        return self.policy_id

    @property
    def result(self) -> str:
        return self.conclusion

    def to_dict(self) -> dict[str, str]:
        return {
            "resource": self.resource,
            "policy_id": self.policy_id,
            "conclusion": self.conclusion,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ResultTriple:
        return cls(
            resource=str(data.get("resource", "") or ""),
            policy_id=str(data.get("policy_id", data.get("check_id", "")) or ""),
            conclusion=normalize_conclusion(data.get("conclusion", data.get("result"))),
        )


@dataclass(frozen=True)
class TripleConflict:
    resource: str
    policy_id: str
    conclusions: tuple[str, ...]
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "policy_id": self.policy_id,
            "conclusions": list(self.conclusions),
            "counts": dict(self.counts),
        }


@dataclass(frozen=True)
class CanonicalFinding:
    triple: ResultTriple
    fingerprint: str
    data: Any
    source: Any = None

    @property
    def sort_key(self) -> tuple[str, str, str, str]:
        return self.triple.resource, self.triple.policy_id, self.triple.conclusion, self.fingerprint

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": self.triple.resource,
            "policy_id": self.triple.policy_id,
            "conclusion": self.triple.conclusion,
            "fingerprint": self.fingerprint,
            "record": self.data,
        }


@dataclass
class NormalizedScan:
    findings: list[CanonicalFinding]
    duplicates_removed: int = 0
    conflicts: list[TripleConflict] = field(default_factory=list)
    conflict_policy: str = ConflictPolicyName.KEEP_ALL.value

    @property
    def triples(self) -> list[ResultTriple]:
        return [finding.triple for finding in self.findings]

    def to_snapshot(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "duplicates_removed": self.duplicates_removed,
            "conflict_policy": self.conflict_policy,
            "conflicts": [conflict.to_dict() for conflict in self.conflicts],
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass(frozen=True)
class DiffEntry:
    change: str
    resource: str
    policy_id: str
    old: CanonicalFinding | None = None
    new: CanonicalFinding | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str]:
        return self.resource, self.policy_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "change": self.change,
            "resource": self.resource,
            "policy_id": self.policy_id,
            "old": self.old.to_dict() if self.old is not None else None,
            "new": self.new.to_dict() if self.new is not None else None,
            "details": self.details,
        }

    def render(self) -> list[str]:
        lines = [f"{self.change.upper()}: {self.resource} :: {self.policy_id}"]
        if self.old is not None:
            lines.append(f"  old conclusion: {self.old.triple.conclusion}")
        if self.new is not None:
            lines.append(f"  new conclusion: {self.new.triple.conclusion}")
        for reason in self.details.get("reasons", []):
            lines.append(f"  reason: {reason}")
        return lines


@dataclass
class ScanDiff:
    old_scan: NormalizedScan
    new_scan: NormalizedScan
    added: list[DiffEntry] = field(default_factory=list)
    removed: list[DiffEntry] = field(default_factory=list)
    changed: list[DiffEntry] = field(default_factory=list)
    unchanged: list[DiffEntry] = field(default_factory=list)
    unchanged_count: int = 0
    conflicts: list[TripleConflict] = field(default_factory=list)

    @property
    def identical(self) -> bool:
        return not self.added and not self.removed and not self.changed

    def summary(self) -> dict[str, int]:
        return {
            "added": len(self.added),
            "removed": len(self.removed),
            "changed": len(self.changed),
            "unchanged": self.unchanged_count,
            "conflicts": len(self.conflicts),
        }

    def to_dict(self, include_unchanged: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": DIFF_SCHEMA_VERSION,
            "identical": self.identical,
            "summary": self.summary(),
            "added": [entry.to_dict() for entry in self.added],
            "removed": [entry.to_dict() for entry in self.removed],
            "changed": [entry.to_dict() for entry in self.changed],
            "conflicts": [conflict.to_dict() for conflict in self.conflicts],
        }
        if include_unchanged:
            result["unchanged"] = [entry.to_dict() for entry in self.unchanged]
        return result

    def render_text(self, limit: int | None = 100) -> str:
        summary = self.summary()
        lines = [
            "Checkov deterministic scan diff",
            f"identical: {str(self.identical).lower()}",
            "added: {added} | removed: {removed} | changed: {changed} | unchanged: {unchanged} | conflicts: {conflicts}".format(
                **summary
            ),
            "",
        ]

        sections = (
            ("ADDED", self.added),
            ("REMOVED", self.removed),
            ("CHANGED", self.changed),
        )
        shown = 0
        truncated = False
        for title, entries in sections:
            if not entries:
                continue
            lines.append(f"[{title}] ({len(entries)})")
            for entry in entries:
                if limit is not None and shown >= limit:
                    truncated = True
                    break
                lines.extend(f"  {line}" for line in entry.render())
                shown += 1
            lines.append("")
            if truncated:
                break

        if truncated:
            lines.append(f"Showing first {limit} changed entries; use --limit 0 for all entries.")
        if self.conflicts:
            lines.append(f"[CONFLICTS] ({len(self.conflicts)})")
            for conflict in self.conflicts[: (limit or len(self.conflicts))]:
                lines.append(f"  {conflict.resource} :: {conflict.policy_id} -> {', '.join(conflict.conclusions)}")
        return "\n".join(lines).rstrip() + "\n"


def normalize_conclusion(value: Any) -> str:
    if value is None:
        return "UNKNOWN"
    if isinstance(value, Enum):
        value = value.value
    text = str(value).strip().upper().replace("-", "_").replace(" ", "_")
    text = CONCLUSION_ALIASES.get(text, text)
    return text if text in CONCLUSION_PRECEDENCE else "UNKNOWN"


def _attribute(source: Any, name: str, default: Any = None) -> Any:
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)


def resource_of(record: Any) -> str:
    for name in ("resource", "resource_id", "resource_name", "resource_address"):
        value = _attribute(record, name)
        if value:
            return str(value)
    return ""


def policy_id_of(record: Any) -> str:
    for name in ("policy_id", "check_id", "checkId", "policy"):
        value = _attribute(record, name)
        if value:
            return str(value)
    bc_check_id = _attribute(record, "bc_check_id")
    return str(bc_check_id or "unknown-policy")


def conclusion_of(record: Any) -> str:
    check_result = _attribute(record, "check_result")
    raw_result: Any = None
    if isinstance(check_result, Mapping):
        raw_result = check_result.get("result")
    elif check_result is not None:
        raw_result = getattr(check_result, "result", check_result)
    if raw_result is None:
        raw_result = _attribute(record, "result")
    return normalize_conclusion(raw_result)


def result_triple(record: Any) -> ResultTriple:
    if isinstance(record, CanonicalFinding):
        return record.triple
    if isinstance(record, ResultTriple):
        return record
    if isinstance(record, Mapping) and "triple" in record and isinstance(record["triple"], Mapping):
        return ResultTriple.from_mapping(record["triple"])
    return ResultTriple(resource_of(record), policy_id_of(record), conclusion_of(record))


def to_jsonable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [to_jsonable(item) for item in value]
    if isinstance(value, tuple):
        return [to_jsonable(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if hasattr(value, "__dict__"):
        return to_jsonable(vars(value))
    return str(value)


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=json_default,
    )


def json_default(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (set, frozenset)):
        return list(value)
    if hasattr(value, "__dict__"):
        return vars(value)
    if hasattr(value, "__slots__"):
        return {slot: getattr(value, slot) for slot in value.__slots__ if hasattr(value, slot)}
    return str(value)


def canonical_fingerprint(record: Any) -> str:
    return hashlib.sha256(canonical_json(record).encode("utf-8")).hexdigest()


def finding_from_record(record: Any) -> CanonicalFinding:
    if isinstance(record, CanonicalFinding):
        return record

    triple = result_triple(record)
    fingerprint = canonical_fingerprint(record)
    return CanonicalFinding(triple=triple, fingerprint=fingerprint, data=record, source=record)


def _records_from_mapping(payload: Mapping[str, Any]) -> list[Any] | None:
    findings = payload.get("findings")
    if isinstance(findings, list):
        records: list[Any] = []
        for item in findings:
            if isinstance(item, Mapping) and isinstance(item.get("record"), Mapping):
                records.append(item["record"])
            else:
                records.append(item)
        return records

    sections: list[Mapping[str, Any]] = []
    checks = payload.get("checks")
    results = payload.get("results")
    if isinstance(checks, Mapping):
        sections.append(checks)
    if isinstance(results, Mapping):
        sections.append(results)

    category_keys = ("passed_checks", "failed_checks", "skipped_checks")
    has_direct_categories = any(isinstance(payload.get(key), list) for key in category_keys)
    if not sections and not has_direct_categories:
        if isinstance(payload.get("summary"), Mapping):
            return []
        return None

    records = []
    for section in sections:
        for key in category_keys:
            section_records = section.get(key)
            if isinstance(section_records, list):
                records.extend(section_records)
    for key in category_keys:
        direct_records = payload.get(key)
        if isinstance(direct_records, list):
            records.extend(direct_records)
    return records


def iter_records(source: Any) -> Iterator[Any]:
    if source is None:
        return
    if isinstance(source, CanonicalFinding):
        yield source
        return
    if isinstance(source, Mapping):
        records = _records_from_mapping(source)
        if records is not None:
            yield from records
            return
        yield source
        return

    has_report_categories = all(hasattr(source, name) for name in ("passed_checks", "failed_checks", "skipped_checks"))
    if has_report_categories:
        for attribute_name in ("passed_checks", "failed_checks", "skipped_checks"):
            category_records = getattr(source, attribute_name)
            if isinstance(category_records, Iterable) and not isinstance(category_records, (str, bytes, Mapping)):
                yield from category_records
        return

    if isinstance(source, (str, bytes)):
        yield source
        return
    if isinstance(source, Iterable):
        for item in source:
            yield from iter_records(item)
        return
    yield source


def _validate_conflict_policy(conflict_policy: str) -> ConflictPolicy:
    try:
        return ConflictPolicyName(conflict_policy).value
    except ValueError as exc:
        valid = ", ".join(policy.value for policy in ConflictPolicyName)
        raise DeterministicResultError(
            f"Invalid conflict policy {conflict_policy!r}; expected one of: {valid}"
        ) from exc


def _build_conflicts(findings: list[CanonicalFinding]) -> list[TripleConflict]:
    groups: dict[tuple[str, str], list[CanonicalFinding]] = defaultdict(list)
    for finding in findings:
        groups[(finding.triple.resource, finding.triple.policy_id)].append(finding)

    conflicts: list[TripleConflict] = []
    for resource, policy_id in sorted(groups):
        group = groups[(resource, policy_id)]
        conclusions = sorted({finding.triple.conclusion for finding in group})
        if len(conclusions) > 1:
            counts = dict(sorted(Counter(finding.triple.conclusion for finding in group).items()))
            conflicts.append(TripleConflict(resource, policy_id, tuple(conclusions), counts))
    return conflicts


def normalize_findings(
    source: Any,
    *,
    conflict_policy: str = ConflictPolicyName.KEEP_ALL.value,
    dedupe: bool = True,
) -> NormalizedScan:
    """Normalize arbitrary scan records into a total-ordered canonical scan."""

    policy = _validate_conflict_policy(conflict_policy)
    raw_findings = [finding_from_record(record) for record in iter_records(source)]

    unique_by_fingerprint: dict[str, CanonicalFinding] = {}
    duplicates_removed = 0
    if dedupe:
        for finding in raw_findings:
            if finding.fingerprint in unique_by_fingerprint:
                duplicates_removed += 1
                continue
            unique_by_fingerprint[finding.fingerprint] = finding
        findings = list(unique_by_fingerprint.values())
    else:
        findings = list(raw_findings)

    conflicts = _build_conflicts(findings)
    if policy == ConflictPolicyName.FAIL.value and conflicts:
        raise ConclusionConflictError(conflicts)

    if policy == ConflictPolicyName.CONSERVATIVE.value and conflicts:
        groups: dict[tuple[str, str], list[CanonicalFinding]] = defaultdict(list)
        for finding in findings:
            groups[(finding.triple.resource, finding.triple.policy_id)].append(finding)

        resolved_findings: list[CanonicalFinding] = []
        for key in sorted(groups):
            group = groups[key]
            conclusions = {finding.triple.conclusion for finding in group}
            if len(conclusions) > 1:
                chosen = min(conclusions, key=lambda conclusion: CONCLUSION_PRECEDENCE.get(conclusion, 99))
                group = [finding for finding in group if finding.triple.conclusion == chosen]
            resolved_findings.extend(group)
        findings = resolved_findings

    findings.sort(key=lambda finding: finding.sort_key)
    return NormalizedScan(
        findings=findings,
        duplicates_removed=duplicates_removed,
        conflicts=conflicts,
        conflict_policy=policy,
    )


def merge_scan_chunks(
    chunks: Iterable[Any],
    *,
    conflict_policy: str = ConflictPolicyName.KEEP_ALL.value,
    dedupe: bool = True,
) -> NormalizedScan:
    """Merge results produced by concurrent workers or shards in arrival order."""

    records: list[Any] = []
    for chunk in chunks:
        records.extend(iter_records(chunk))
    return normalize_findings(records, conflict_policy=conflict_policy, dedupe=dedupe)


def normalize_report(
    report: Any,
    *,
    conflict_policy: str = ConflictPolicyName.KEEP_ALL.value,
    dedupe: bool = True,
) -> NormalizedScan:
    """Sort and deduplicate a Checkov ``Report`` in place at the output boundary."""

    normalized = normalize_findings(report, conflict_policy=conflict_policy, dedupe=dedupe)
    categories = (
        ("PASSED", "passed_checks"),
        ("FAILED", "failed_checks"),
        ("SKIPPED", "skipped_checks"),
    )
    for conclusion, attribute_name in categories:
        setattr(
            report,
            attribute_name,
            [
                finding.source
                for finding in normalized.findings
                if finding.triple.conclusion == conclusion and finding.source is not None
            ],
        )

    parsing_errors = getattr(report, "parsing_errors", None)
    if isinstance(parsing_errors, list):
        report.parsing_errors = sorted({str(error) for error in parsing_errors})

    return normalized


def normalize_reports(
    reports: Iterable[Any],
    *,
    conflict_policy: str = ConflictPolicyName.KEEP_ALL.value,
    dedupe: bool = True,
) -> list[NormalizedScan]:
    normalized_reports: list[NormalizedScan] = []
    for report in reports:
        if all(hasattr(report, name) for name in ("passed_checks", "failed_checks", "skipped_checks")):
            normalized_reports.append(normalize_report(report, conflict_policy=conflict_policy, dedupe=dedupe))
        else:
            normalized_reports.append(normalize_findings(report, conflict_policy=conflict_policy, dedupe=dedupe))
    return normalized_reports


def load_scan_payload(path: str | Path) -> Any:
    with Path(path).open("r", encoding="utf-8") as scan_file:
        return json.load(scan_file)


def snapshot_from_file(path: str | Path, *, conflict_policy: str = ConflictPolicyName.KEEP_ALL.value) -> NormalizedScan:
    return normalize_findings(load_scan_payload(path), conflict_policy=conflict_policy)


def _group_by_resource_policy(scan: NormalizedScan) -> dict[tuple[str, str], list[CanonicalFinding]]:
    groups: dict[tuple[str, str], list[CanonicalFinding]] = defaultdict(list)
    for finding in scan.findings:
        groups[(finding.triple.resource, finding.triple.policy_id)].append(finding)
    return groups


def _dedupe_conflicts(conflicts: Iterable[TripleConflict]) -> list[TripleConflict]:
    seen: set[tuple[str, str, tuple[str, ...], tuple[tuple[str, int], ...]]] = set()
    result: list[TripleConflict] = []
    for conflict in conflicts:
        signature = (
            conflict.resource,
            conflict.policy_id,
            conflict.conclusions,
            tuple(sorted(conflict.counts.items())),
        )
        if signature not in seen:
            seen.add(signature)
            result.append(conflict)
    return result


def compare_scans(
    old_scan: NormalizedScan | Any,
    new_scan: NormalizedScan | Any,
    *,
    include_unchanged: bool = False,
    conflict_policy: str = ConflictPolicyName.KEEP_ALL.value,
) -> ScanDiff:
    old = (
        old_scan
        if isinstance(old_scan, NormalizedScan)
        else normalize_findings(old_scan, conflict_policy=conflict_policy)
    )
    new = (
        new_scan
        if isinstance(new_scan, NormalizedScan)
        else normalize_findings(new_scan, conflict_policy=conflict_policy)
    )

    old_groups = _group_by_resource_policy(old)
    new_groups = _group_by_resource_policy(new)
    diff = ScanDiff(old_scan=old, new_scan=new)
    diff.conflicts = _dedupe_conflicts([*old.conflicts, *new.conflicts])

    for key in sorted(set(old_groups) | set(new_groups)):
        resource, policy_id = key
        old_group = old_groups.get(key, [])
        new_group = new_groups.get(key, [])
        old_fingerprints = {finding.fingerprint for finding in old_group}
        new_fingerprints = {finding.fingerprint for finding in new_group}

        old_only = [finding for finding in old_group if finding.fingerprint not in new_fingerprints]
        new_only = [finding for finding in new_group if finding.fingerprint not in old_fingerprints]

        if not old_only and not new_only:
            diff.unchanged_count += len(old_group)
            if include_unchanged:
                diff.unchanged.append(DiffEntry("unchanged", resource, policy_id, old=old_group[0], new=new_group[0]))
            continue

        if not old_group:
            for finding in new_only:
                diff.added.append(DiffEntry("added", resource, policy_id, new=finding))
            continue

        if not new_group:
            for finding in old_only:
                diff.removed.append(DiffEntry("removed", resource, policy_id, old=finding))
            continue

        old_conclusions = sorted({finding.triple.conclusion for finding in old_group})
        new_conclusions = sorted({finding.triple.conclusion for finding in new_group})
        reasons: list[str] = []
        if old_conclusions != new_conclusions:
            reasons.append("conclusion_changed")

        old_triples = {finding.triple for finding in old_group}
        new_triples = {finding.triple for finding in new_group}
        if old_triples.intersection(new_triples) and (old_only or new_only):
            reasons.append("finding_payload_changed")
        if not reasons:
            reasons.append("result_set_changed")

        diff.changed.append(
            DiffEntry(
                "changed",
                resource,
                policy_id,
                old=old_only[0] if old_only else old_group[0],
                new=new_only[0] if new_only else new_group[0],
                details={
                    "reasons": reasons,
                    "old_conclusions": old_conclusions,
                    "new_conclusions": new_conclusions,
                    "old_triples": [triple.to_dict() for triple in sorted(old_triples)],
                    "new_triples": [triple.to_dict() for triple in sorted(new_triples)],
                },
            )
        )

    return diff


def compare_scan_files(
    old_path: str | Path,
    new_path: str | Path,
    *,
    include_unchanged: bool = False,
    conflict_policy: str = ConflictPolicyName.KEEP_ALL.value,
) -> ScanDiff:
    old_scan = snapshot_from_file(old_path, conflict_policy=conflict_policy)
    new_scan = snapshot_from_file(new_path, conflict_policy=conflict_policy)
    return compare_scans(old_scan, new_scan, include_unchanged=include_unchanged)


def canonical_snapshot_json(source: Any, *, conflict_policy: str = ConflictPolicyName.KEEP_ALL.value) -> str:
    return json.dumps(
        normalize_findings(source, conflict_policy=conflict_policy).to_snapshot(),
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="checkov-diff",
        description="Normalize Checkov JSON scan results by resource-policy-conclusion triples and compare them.",
    )
    parser.add_argument("old_scan", nargs="?", type=Path, help="Previous Checkov JSON report or canonical snapshot")
    parser.add_argument("new_scan", nargs="?", type=Path, help="Current Checkov JSON report or canonical snapshot")
    parser.add_argument(
        "--normalize",
        type=Path,
        help="Normalize one Checkov JSON report and print its stable canonical snapshot",
    )
    parser.add_argument("--output", "-o", type=Path, help="Write output to this file instead of stdout")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Diff output format")
    parser.add_argument(
        "--conflict-policy",
        choices=[policy.value for policy in ConflictPolicyName],
        default=ConflictPolicyName.KEEP_ALL.value,
        help="How to handle same resource-policy pairs with different conclusions",
    )
    parser.add_argument(
        "--fail-on",
        choices=("changes", "conflicts", "any", "never"),
        default="changes",
        help="Exit code 1 condition for CI gates",
    )
    parser.add_argument(
        "--include-unchanged", action="store_true", help="Include unchanged resource-policy entries in JSON"
    )
    parser.add_argument("--limit", type=int, default=100, help="Maximum text entries to show; 0 means unlimited")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    text_limit = None if args.limit == 0 else args.limit

    try:
        if args.normalize is not None:
            normalized_scan = snapshot_from_file(args.normalize, conflict_policy=args.conflict_policy)
            output = json.dumps(normalized_scan.to_snapshot(), ensure_ascii=False, indent=2, sort_keys=True)
            if args.output is not None:
                args.output.write_text(output + "\n", encoding="utf-8")
            else:
                print(output)
            return 0

        if args.old_scan is None or args.new_scan is None:
            parser.error("both OLD_SCAN and NEW_SCAN are required unless --normalize is used")

        diff = compare_scan_files(
            args.old_scan,
            args.new_scan,
            include_unchanged=args.include_unchanged,
            conflict_policy=args.conflict_policy,
        )

        if args.format == "json":
            output = json.dumps(diff.to_dict(include_unchanged=args.include_unchanged), indent=2, sort_keys=True)
        else:
            output = diff.render_text(limit=text_limit)

        if args.output is not None:
            args.output.write_text(output + "\n", encoding="utf-8")
        else:
            print(output)

        if args.fail_on in ("changes", "any") and not diff.identical:
            return 1
        if args.fail_on in ("conflicts", "any") and diff.conflicts:
            return 1
        return 0
    except (OSError, json.JSONDecodeError, DeterministicResultError) as exc:
        print(f"checkov-diff: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
