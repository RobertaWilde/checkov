---
layout: default
published: true
title: Deterministic Scan Results and Diff
nav_order: 30
---

# Deterministic Scan Results and Diff

Checkov normalizes findings at the output boundary. Every finding is represented by the stable
`(resource, policy_id, conclusion)` triple, where:

- `resource` is the Checkov resource identifier,
- `policy_id` is the stable Checkov check ID such as `CKV_AWS_18` (not the display-only BC ID),
- `conclusion` is one of `PASSED`, `FAILED`, `SKIPPED`, or `UNKNOWN`.

Records are sorted by that triple. Equal triples receive a deterministic canonical fingerprint
tie-breaker, so result order does not depend on worker completion order, dictionary iteration, or
the order in which parallel report chunks are merged. Exact duplicate findings are removed.
Skipped policies remain first-class `SKIPPED` findings and are never dropped during normalization.

Normalization is enabled by default for JSON, CLI, SARIF, JUnit XML, and other report outputs.
Use `--no-deterministic-output` only when preserving the historical runner order is required.

## Compare Two Scan Files

Generate two JSON reports from the same immutable IaC revision. `--soft-fail` keeps the scan command
successful when the repository contains failing policies while the JSON still contains all results:

```bash
checkov -d . -o json --soft-fail > scan-1.json
checkov -d . -o json --soft-fail > scan-2.json

checkov-diff scan-1.json scan-2.json
```

The command exits `0` when the normalized scans are item-by-item identical and `1` when added,
removed, or changed resource-policy conclusions are found. Use JSON for CI artifacts:

```bash
checkov-diff expected.json current.json --format json --output deterministic-diff.json
```

The same comparison is available through the Checkov CLI:

```bash
checkov --scan-diff expected.json current.json --scan-diff-format json
```

Create a stable canonical snapshot from any Checkov JSON report:

```bash
checkov-diff --normalize scan.json --output canonical-snapshot.json
```

## CI Gate Pattern

A reproducible gate can compare the current normalized scan with a reviewed expected snapshot:

```bash
checkov -d . -o json --soft-fail > current.json
checkov-diff .checkov/expected-results.json current.json --fail-on changes
```

For a repeatability check, run the scan twice in separate jobs or steps and compare the artifacts.
The 100,000-resource regression test in `tests/common/output/test_deterministic.py` verifies that
two differently ordered and chunked scans produce the same ordered triples and fingerprints.

## Concurrent Merges and Conclusion Conflicts

The Python API accepts parallel worker chunks, `Report` objects, raw Checkov JSON payloads, or
iterables of records:

```python
from checkov.common.output.deterministic import compare_scans, merge_scan_chunks

normalized = merge_scan_chunks(parallel_worker_chunks)
diff = compare_scans(first_scan_json, second_scan_json)
```

If the same resource and policy produce different conclusions, the default `keep_all` policy keeps
both triples and records a conflict. This makes the ambiguity visible in the diff and report data.
Two optional resolution modes are available:

- `conservative`: retain the strongest gate conclusion using `FAILED > UNKNOWN > SKIPPED > PASSED`.
- `fail`: raise `ConclusionConflictError` so the pipeline fails and requires investigation.

```bash
checkov-diff old.json new.json --conflict-policy conservative
checkov-diff old.json new.json --conflict-policy fail --fail-on conflicts
```

The diff classifies changes as `added`, `removed`, or `changed`. A change from `PASSED` to `FAILED`
for the same resource and policy includes the `conclusion_changed` reason.
