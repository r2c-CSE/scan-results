"""
Semgrep **Code (SAST)**, **Supply Chain (SCA)**, and **Secrets** rows in one stream.

Each row gets ``_semgrep_product`` (`sast`, `sca`, `secrets`) and ``_merge_key`` for dedup.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

import debug_log

ISSUE_SAST = "sast"
ISSUE_SCA = "sca"

DEFAULT_ISSUE_TYPES = (ISSUE_SAST, ISSUE_SCA)


def _rows_from_product_block(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if isinstance(raw, list):
        return [x for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict):
        return list(raw.get("findings") or raw.get("Findings") or [])
    return []


def _has_named_product_blocks(resp: dict[str, Any]) -> bool:
    for k in (
        "sastFindings",
        "sast_findings",
        "codeFindings",
        "code_findings",
        "scaFindings",
        "sca_findings",
        "supplyChainFindings",
        "supply_chain_findings",
    ):
        if resp.get(k) is not None:
            return True
    return False


def _row_looks_sca(x: dict[str, Any]) -> bool:
    if x.get("scaDetails") or x.get("sca_details") or x.get("reachableDependencies"):
        return True
    m = str(x.get("issue_type") or x.get("issueType") or x.get("category") or "").lower()
    return "sca" in m or "supply" in m or "dependency" in m or "deps" in m


def _rows_from_unified_findings_list(resp: dict[str, Any], issue_type: str) -> list[dict[str, Any]]:
    """Some API builds use a single ``findings`` list instead of ``sastFindings``/``scaFindings``."""
    alt = resp.get("findings") or resp.get("Findings")
    if not isinstance(alt, list):
        return []
    out: list[dict[str, Any]] = []
    for x in alt:
        if not isinstance(x, dict):
            continue
        is_sca = _row_looks_sca(x)
        if issue_type == ISSUE_SCA:
            if is_sca:
                out.append(dict(x))
        elif not is_sca:
            out.append(dict(x))
    return out


def extract_findings_rows(resp: dict[str, Any], issue_type: str) -> list[dict[str, Any]]:
    if issue_type == ISSUE_SCA:
        block = (
            resp.get("scaFindings")
            or resp.get("sca_findings")
            or resp.get("supplyChainFindings")
            or resp.get("supply_chain_findings")
        )
    else:
        block = (
            resp.get("sastFindings")
            or resp.get("sast_findings")
            or resp.get("codeFindings")
            or resp.get("code_findings")
        )
    rows = _rows_from_product_block(block)
    if not rows and not _has_named_product_blocks(resp):
        rows = _rows_from_unified_findings_list(resp, issue_type)
    for r in rows:
        r = dict(r)
        r["_semgrep_product"] = issue_type
        r["_merge_key"] = f"{issue_type}:{_raw_id(r)}"
    return rows


def _raw_id(row: dict[str, Any]) -> str:
    rid = row.get("id")
    if rid is None:
        rid = row.get("finding_id")
    return str(rid)


def normalize_secret_row(sec: dict[str, Any]) -> dict[str, Any]:
    repo = sec.get("repository") or {}
    path_line = str(sec.get("findingPath") or "")
    parts = path_line.rsplit(":", 1)
    path = parts[0] if parts else ""
    line: int | str = parts[1] if len(parts) > 1 else ""
    try:
        line = int(line) if line != "" else ""
    except ValueError:
        pass
    rid = sec.get("id")
    out = {
        "id": rid,
        "ref": sec.get("ref"),
        "severity": str(sec.get("severity") or "unknown").lower().replace("severity_", ""),
        "rule": {"name": str(sec.get("type") or sec.get("ruleHashId") or "secret")},
        "rule_name": str(sec.get("type") or "secret"),
        "location": {"path": path, "line": line},
        "line_of_code_url": sec.get("findingPathUrl") or sec.get("finding_path_url"),
        "created_at": sec.get("createdAt") or sec.get("created_at"),
        "relevant_since": sec.get("updatedAt") or sec.get("updated_at"),
        "_semgrep_product": "secrets",
        "_merge_key": f"secrets:{rid}",
        "_raw_secret": sec,
    }
    return out


def count_findings_on_page(resp: dict[str, Any], issue_type: str) -> int:
    return len(extract_findings_rows(resp, issue_type))


def paginate_ref_multiproduct(
    list_findings: Callable[..., dict[str, Any]],
    *,
    deployment_slug: str,
    repos: list[str] | None,
    ref: str,
    since_epoch: float | None,
    dedup: bool,
    issue_types: tuple[str, ...],
    page_size: int,
    repository_ids: list[int] | None = None,
    repo_fallback_names: list[str] | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for it in issue_types:
        page = 0
        while True:
            resp = list_findings(
                deployment_slug,
                repos=repos,
                ref=ref,
                since_epoch=since_epoch,
                page=page,
                page_size=page_size,
                dedup=dedup,
                issue_type=it,
                repository_ids=repository_ids,
                repo_fallback_names=repo_fallback_names,
            )
            rows = extract_findings_rows(resp, it)
            if debug_log.enabled():
                debug_log.line(
                    f"paginate_ref_multiproduct ref={ref!r} issue_type={it!r} page={page} "
                    f"page_rows={len(rows)} cumulative={len(out) + len(rows)}"
                )
            out.extend(rows)
            if len(rows) < page_size:
                if debug_log.enabled():
                    debug_log.line(f"  short page, end ref={ref!r} issue_type={it!r}")
                break
            page += 1
    return out


def paginate_no_ref_multiproduct(
    list_findings: Callable[..., dict[str, Any]],
    *,
    deployment_slug: str,
    repos: list[str] | None,
    since_epoch: float | None,
    dedup: bool,
    issue_types: tuple[str, ...],
    page_size: int,
    max_rows: int | None,
    repository_ids: list[int] | None = None,
    repo_fallback_names: list[str] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """
    Paginate ListFindings with no ``ref`` (all refs for the repo filter).

    ``max_rows`` None = paginate until a short page (no row cap). Otherwise cap total rows per issue type.
    """
    out: list[dict[str, Any]] = []
    truncated = False
    for it in issue_types:
        page = 0
        got = 0
        while max_rows is None or got < max_rows:
            resp = list_findings(
                deployment_slug,
                repos=repos,
                ref=None,
                since_epoch=since_epoch,
                page=page,
                page_size=page_size,
                dedup=dedup,
                issue_type=it,
                repository_ids=repository_ids,
                repo_fallback_names=repo_fallback_names,
            )
            rows = extract_findings_rows(resp, it)
            if debug_log.enabled():
                debug_log.line(
                    f"paginate_no_ref_multiproduct issue_type={it!r} page={page} "
                    f"got_rows={len(rows)} cumulative={got + len(rows)} max_rows={max_rows!r}"
                )
            if max_rows is None:
                chunk = rows
            else:
                remaining = max_rows - got
                chunk = rows[:remaining]
            out.extend(chunk)
            got += len(chunk)
            if len(rows) < page_size:
                if debug_log.enabled():
                    debug_log.line(f"  short page ({len(rows)} < {page_size}), end issue_type={it!r}")
                break
            page += 1
            if max_rows is not None and got >= max_rows and len(rows) == page_size:
                truncated = True
                if debug_log.enabled():
                    debug_log.line(f"  hit max_rows cap for issue_type={it!r}, truncated=True")
                break
    return out, truncated


def since_epoch_to_secrets_iso(since_epoch: float | None) -> str | None:
    if since_epoch is None:
        return None
    return (
        datetime.fromtimestamp(since_epoch, tz=timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def paginate_secrets_matching(
    list_secrets: Callable[..., dict[str, Any]],
    *,
    deployment_id: int,
    project: str,
    since_iso: str | None,
    keep_row: Callable[[dict[str, Any]], bool],
    max_rows: int,
    page_limit: int = 100,
    max_list_calls: int = 2500,
) -> tuple[list[dict[str, Any]], bool]:
    """
    Walk secrets cursor pages; keep rows for ``project`` and ``keep_row(raw_secret_dict)``.
    Returns ``(rows, truncated)``. ``truncated`` if stopped by ``max_list_calls`` (avoids long hangs
    when no rows match).
    """
    out: list[dict[str, Any]] = []
    cursor: str | None = None
    calls = 0
    while calls < max_list_calls and len(out) < max_rows:
        data = list_secrets(
            deployment_id,
            cursor=cursor,
            limit=page_limit,
            since=since_iso,
        )
        findings = data.get("findings") or []
        if debug_log.enabled():
            kept_proj = sum(
                1
                for sec in findings
                if not (
                    (sec.get("repository") or {}).get("name")
                    and project
                    and str((sec.get("repository") or {}).get("name")).strip().lower()
                    != project.strip().lower()
                )
            )
            debug_log.line(
                f"paginate_secrets_matching call={calls} cursor={cursor!r} "
                f"page_findings={len(findings)} same_project~={kept_proj} out_total={len(out)}"
            )
        for sec in findings:
            repo = (sec.get("repository") or {}).get("name")
            if repo and project and repo.strip().lower() != project.strip().lower():
                continue
            if not keep_row(sec):
                continue
            out.append(normalize_secret_row(sec))
            if len(out) >= max_rows:
                break
        cursor = data.get("cursor")
        calls += 1
        if not cursor or not findings:
            break
    truncated = bool(cursor) and calls >= max_list_calls
    return out, truncated
