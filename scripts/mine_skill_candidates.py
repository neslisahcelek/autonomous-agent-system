"""Zero-dependency deterministic skill-candidate miner with persistent SKIP gate.

Scans `.autonomous-state/audit.jsonl` (recurring normalized tool errors) and
`.agent-state/papercuts.jsonl` (explicit user/agent friction notes) to surface
recurring project patterns into `.agent-state/skill-candidates.json` with zero
LLM cost. Drafts remain passive until curated by `@skill-curator` and promoted
by a human via `scripts/promote_skill.py`.

Usage:
    python -I -B -X utf8 scripts/mine_skill_candidates.py --target <project_dir> [--min-errors 3] [--min-papercuts 1] [--skip <id>] [--mark-drafted <id>] [--mark-promoted <id>] [--dry-run]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
COMMON_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "common.py"


def _load_common() -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_common_mine", str(COMMON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load shared helper module: {COMMON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


COMMON = _load_common()


def _iter_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file() or COMMON.is_reparse_or_symlink_path(path):
        return []
    records: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _load_existing_store(path: Path) -> dict[str, Any]:
    if not path.is_file() or COMMON.is_reparse_or_symlink_path(path):
        return {"schemaVersion": 1, "skippedIds": [], "candidates": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"schemaVersion": 1, "skippedIds": [], "candidates": {}}
    if not isinstance(data, dict):
        return {"schemaVersion": 1, "skippedIds": [], "candidates": {}}
    skipped = [str(x) for x in data.get("skippedIds", []) if isinstance(x, str)]
    raw_cands = data.get("candidates", {})
    cands = raw_cands if isinstance(raw_cands, dict) else {}
    return {"schemaVersion": 1, "skippedIds": sorted(set(skipped)), "candidates": cands}


def _papercut_id(entry: dict[str, Any]) -> str:
    raw = str(entry.get("summary") or entry.get("issue") or entry.get("description") or entry.get("note") or "").strip()
    norm = " ".join(raw.lower().split())
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]
    return f"papercut-{digest}"


def mine_candidates(
    target_dir: Path,
    min_errors: int = 3,
    min_papercuts: int = 1,
    skip_ids: list[str] | None = None,
    mark_drafted: list[str] | None = None,
    mark_promoted: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    resolved_target = Path(os.path.realpath(str(target_dir)))
    if not resolved_target.is_dir() or COMMON.is_reparse_or_symlink_path(resolved_target):
        raise ValueError(f"Target must be an existing non-symlink directory: {target_dir}")

    audit_path = resolved_target / ".autonomous-state" / "audit.jsonl"
    papercuts_path = resolved_target / ".agent-state" / "papercuts.jsonl"
    out_path = resolved_target / ".agent-state" / "skill-candidates.json"

    store = _load_existing_store(out_path)
    skipped_set: set[str] = set(store["skippedIds"])
    candidates: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in store["candidates"].items() if isinstance(v, dict)
    }

    for sid in skip_ids or []:
        sid_clean = sid.strip()
        if sid_clean:
            skipped_set.add(sid_clean)
            if sid_clean in candidates:
                candidates[sid_clean]["status"] = "skipped"

    for did in mark_drafted or []:
        did_clean = did.strip()
        if did_clean and did_clean in candidates and did_clean not in skipped_set:
            candidates[did_clean]["status"] = "drafted"

    for pid in mark_promoted or []:
        pid_clean = pid.strip()
        if pid_clean and pid_clean in candidates:
            candidates[pid_clean]["status"] = "promoted"

    # 1. Mine recurring normalized errors from .autonomous-state/audit.jsonl
    err_buckets: dict[str, dict[str, Any]] = {}
    for rec in _iter_jsonl(audit_path):
        if str(rec.get("exitStatus") or "").lower() != "error":
            continue
        err_hash = str(rec.get("normalizedErrorHash") or "").strip()
        err_text = COMMON.redact_secrets(str(rec.get("error") or "")).strip()[:240]
        if not err_hash:
            if not err_text:
                continue
            err_hash = COMMON.normalize_error_signature(err_text)
        cid = f"err-{err_hash[:12]}"
        bucket = err_buckets.setdefault(
            cid,
            {
                "id": cid,
                "source": "audit_error",
                "errorHash": err_hash,
                "toolName": str(rec.get("toolName") or "unknown"),
                "sampleError": err_text,
                "sampleSummary": COMMON.redact_secrets(str(rec.get("summary") or ""))[:200],
                "seenCount": 0,
                "sessions": set(),
                "firstSeen": str(rec.get("timestamp") or ""),
                "lastSeen": str(rec.get("timestamp") or ""),
            },
        )
        bucket["seenCount"] += 1
        conv = str(rec.get("conversationId") or "").strip()
        if conv:
            bucket["sessions"].add(conv)
        ts = str(rec.get("timestamp") or "")
        if ts:
            if not bucket["firstSeen"] or ts < bucket["firstSeen"]:
                bucket["firstSeen"] = ts
            if not bucket["lastSeen"] or ts > bucket["lastSeen"]:
                bucket["lastSeen"] = ts

    # 2. Mine explicit friction / correction notes from .agent-state/papercuts.jsonl
    pc_buckets: dict[str, dict[str, Any]] = {}
    for rec in _iter_jsonl(papercuts_path):
        summary = COMMON.redact_secrets(
            str(rec.get("summary") or rec.get("issue") or rec.get("description") or rec.get("note") or "")
        ).strip()[:240]
        if not summary:
            continue
        cid = _papercut_id(rec)
        bucket = pc_buckets.setdefault(
            cid,
            {
                "id": cid,
                "source": "papercut",
                "toolName": str(rec.get("category") or "workflow"),
                "sampleError": summary,
                "sampleSummary": COMMON.redact_secrets(str(rec.get("workaround") or rec.get("fix") or ""))[:200],
                "seenCount": 0,
                "sessions": set(),
                "firstSeen": str(rec.get("timestamp") or ""),
                "lastSeen": str(rec.get("timestamp") or ""),
            },
        )
        bucket["seenCount"] += 1
        ts = str(rec.get("timestamp") or "")
        if ts:
            if not bucket["firstSeen"] or ts < bucket["firstSeen"]:
                bucket["firstSeen"] = ts
            if not bucket["lastSeen"] or ts > bucket["lastSeen"]:
                bucket["lastSeen"] = ts

    new_candidates: list[str] = []

    def _merge_bucket(cid: str, b: dict[str, Any], threshold: int) -> None:
        if b["seenCount"] < threshold:
            return
        if cid in skipped_set:
            if cid in candidates:
                candidates[cid]["status"] = "skipped"
                candidates[cid]["seenCount"] = b["seenCount"]
            return
        existing = candidates.get(cid)
        status = str(existing.get("status") or "pending") if existing else "pending"
        if existing is None:
            new_candidates.append(cid)
        candidates[cid] = {
            "id": cid,
            "source": b["source"],
            "status": status,
            "toolName": b["toolName"],
            "seenCount": b["seenCount"],
            "sessionCount": len(b["sessions"]),
            "sampleError": b["sampleError"],
            "sampleSummary": b["sampleSummary"],
            "firstSeen": b["firstSeen"],
            "lastSeen": b["lastSeen"],
        }

    for cid, b in sorted(err_buckets.items()):
        _merge_bucket(cid, b, max(1, min_errors))
    for cid, b in sorted(pc_buckets.items()):
        _merge_bucket(cid, b, max(1, min_papercuts))

    final_store = {
        "schemaVersion": 1,
        "updatedAt": COMMON.utc_now_iso(),
        "thresholds": {"minErrors": max(1, min_errors), "minPapercuts": max(1, min_papercuts)},
        "skippedIds": sorted(skipped_set),
        "candidates": candidates,
    }

    if not dry_run:
        if out_path.exists() and COMMON.is_reparse_or_symlink_path(out_path):
            raise ValueError(f"Refusing to overwrite symlink/reparse target: {out_path}")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(final_store, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")

    pending = [c for c in candidates.values() if c.get("status") == "pending"]
    return {
        "ok": True,
        "target": str(resolved_target),
        "candidatesFile": str(out_path),
        "dryRun": dry_run,
        "newCandidates": sorted(new_candidates),
        "pendingCount": len(pending),
        "skippedCount": len(skipped_set),
        "pending": pending,
    }


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Mine recurring tool errors and papercuts into .agent-state/skill-candidates.json."
    )
    parser.add_argument("--target", default=".", help="Path to target project root directory (default: .)")
    parser.add_argument("--min-errors", type=int, default=3, help="Minimum repeated error count to surface (default: 3)")
    parser.add_argument("--min-papercuts", type=int, default=1, help="Minimum papercut count to surface (default: 1)")
    parser.add_argument("--skip", action="append", default=[], help="Candidate ID to permanently skip (repeatable)")
    parser.add_argument("--mark-drafted", action="append", default=[], help="Candidate ID to mark as drafted (repeatable)")
    parser.add_argument("--mark-promoted", action="append", default=[], help="Candidate ID to mark as promoted (repeatable)")
    parser.add_argument("--dry-run", action="store_true", help="Report findings without writing skill-candidates.json")
    args = parser.parse_args(argv)

    try:
        result = mine_candidates(
            Path(args.target),
            min_errors=args.min_errors,
            min_papercuts=args.min_papercuts,
            skip_ids=args.skip,
            mark_drafted=args.mark_drafted,
            mark_promoted=args.mark_promoted,
            dry_run=args.dry_run,
        )
    except Exception as exc:
        sys.stderr.write(f"Mine error: {exc}\n")
        return 2

    sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
