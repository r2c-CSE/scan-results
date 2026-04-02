"""
Aggregate Semgrep findings for an MR across Code (SAST), Supply Chain (SCA), and Secrets.

Uses the Findings API and Secrets list API, not the short-window Scan API.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from urllib.parse import quote
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

import debug_log

from ref_candidates import ScmKind, canonical_ref_name

from findings_multiproduct import (
    DEFAULT_ISSUE_TYPES,
    extract_findings_rows,
    paginate_no_ref_multiproduct,
    paginate_ref_multiproduct,
    paginate_secrets_matching,
    since_epoch_to_secrets_iso,
)

_MAX_PAGE = 3000


def _finding_ref(f: dict[str, Any]) -> str | None:
    """Branch/ref for matching; avoid ``default_branch`` until last (it is not the scan ref)."""
    for key in (
        "ref",
        "Ref",
        "branchRef",
        "branch_ref",
        "gitRef",
        "git_ref",
        "headRef",
        "head_ref",
        "headRefName",
        "sourceRef",
        "source_ref",
        "branchName",
        "branch_name",
    ):
        r = f.get(key)
        if r is not None and str(r).strip():
            return str(r).strip()
    scan = f.get("scan") or f.get("Scan")
    if isinstance(scan, dict):
        for key in ("ref", "Ref", "branch", "head_ref", "headRef", "base_ref", "baseRef"):
            r = scan.get(key)
            if r is not None and str(r).strip():
                return str(r).strip()
    repo = f.get("repository")
    if isinstance(repo, dict):
        for key in (
            "ref",
            "Ref",
            "branch",
            "head_ref",
            "headRef",
            "source_ref",
            "sourceRef",
            "default_branch",
            "defaultBranch",
        ):
            r = repo.get(key)
            if r is not None and str(r).strip():
                return str(r).strip()
    return None


def _severity(f: dict[str, Any]) -> str:
    s = f.get("severity")
    return str(s) if s is not None else "unknown"


def _rule_name(f: dict[str, Any]) -> str:
    rule = f.get("rule") or {}
    name = rule.get("name") or f.get("rule_name")
    base = str(name) if name else "unknown"
    prod = f.get("_semgrep_product")
    return f"{prod}:{base}" if prod else base


def _coerce_timestamp_value(v: Any) -> float | None:
    """Parse a single Semgrep timestamp field to epoch seconds."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        x = float(v)
        if x > 1e12:
            x = x / 1000.0
        return x
    s = str(v).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # OpenAPI examples use "2020-11-18 23:28:12.391807+00:00" (space, not T)
    if len(s) >= 19 and s[10] == " " and "T" not in s[:19]:
        s = s[:10] + "T" + s[11:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def finding_timestamp(f: dict[str, Any]) -> float | None:
    """Best-effort event time (display / generic use)."""
    for key in (
        "created_at",
        "createdAt",
        "relevant_since",
        "relevantSince",
        "updated_at",
        "updatedAt",
    ):
        t = _coerce_timestamp_value(f.get(key))
        if t is not None:
            return t
    return None


def finding_time_for_until_cutoff(f: dict[str, Any]) -> float | None:
    """Prefer detection / activity times for ``--until-date`` (not first-seen-only)."""
    for key in (
        "relevant_since",
        "relevantSince",
        "updated_at",
        "updatedAt",
        "created_at",
        "createdAt",
    ):
        t = _coerce_timestamp_value(f.get(key))
        if t is not None:
            return t
    return None


def filter_findings_by_until(
    rows: list[dict[str, Any]],
    *,
    until_epoch: float | None,
) -> list[dict[str, Any]]:
    """
    Apply only the upper bound client-side.

    ListFindings already applies ``since`` server-side against **relevant_since** (see Semgrep API docs).
    We used to re-apply ``since`` here using ``created_at`` first, which dropped re-detected findings
    (old ``created_at``, new ``relevant_since`` inside the window).
    """
    if until_epoch is None:
        if debug_log.enabled():
            debug_log.line(f"filter_findings_by_until: until_epoch=None passthrough n={len(rows)}")
        return list(rows)
    out: list[dict[str, Any]] = []
    dropped = 0
    dropped_no_ts = 0
    for f in rows:
        ts = finding_time_for_until_cutoff(f)
        if ts is not None and ts > until_epoch:
            dropped += 1
            if debug_log.enabled() and dropped <= 5:
                debug_log.line(
                    f"  until drop id={f.get('id')!r} ts={ts} until={until_epoch} "
                    f"product={f.get('_semgrep_product')!r}"
                )
            continue
        if ts is None:
            dropped_no_ts += 1
        out.append(f)
    if debug_log.enabled():
        debug_log.line(
            f"filter_findings_by_until: in={len(rows)} out={len(out)} "
            f"dropped_after_until={dropped} kept_missing_ts={dropped_no_ts} until_epoch={until_epoch}"
        )
    return out


def _coerce_http_url(v: Any) -> str | None:
    if isinstance(v, str):
        t = v.strip()
        if t.startswith("http://") or t.startswith("https://"):
            return t
    return None


_PORTAL_LINK_KEYS: tuple[str, ...] = (
    "url",
    "finding_url",
    "findingUrl",
    "findingURL",
    "deep_link",
    "deepLink",
    "deepLinkUrl",
    "deep_link_url",
    "issue_url",
    "issueUrl",
    "semgrep_url",
    "semgrepUrl",
    "view_url",
    "viewUrl",
    "details_url",
    "detailsUrl",
    "html_url",
    "htmlUrl",
    "permalink",
    "app_url",
    "appUrl",
    "portal_url",
    "portalUrl",
    "link",
)

_NESTED_URL_BLOCKS: tuple[str, ...] = (
    "triage",
    "links",
    "metadata",
    "meta",
    "repository",
    "scm",
    "source",
    "scan",
)


def _flatten_for_url_extract(f: dict[str, Any]) -> dict[str, Any]:
    """Merge normalized row with raw API payload (e.g. secrets ``_raw_secret``) for URL fields."""
    out = dict(f)
    raw = f.get("_raw_secret")
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k not in out or out.get(k) in (None, ""):
                out[k] = v
    return out


def _deep_collect_semgrep_https(obj: Any, out: list[str], *, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        return
    if isinstance(obj, str) and obj.startswith("https://semgrep.dev"):
        out.append(obj)
        return
    if isinstance(obj, dict):
        for v in obj.values():
            _deep_collect_semgrep_https(v, out, depth=depth + 1, max_depth=max_depth)
    elif isinstance(obj, list):
        for v in obj[:80]:
            _deep_collect_semgrep_https(v, out, depth=depth + 1, max_depth=max_depth)


def _score_semgrep_portal_url(u: str) -> int:
    if not u.startswith(("https://semgrep.dev", "http://semgrep.dev")):
        return 0
    if "/api/" in u:
        return 0
    low = u.lower()
    if "/playground/" in low:
        return 0
    # Finding detail page: https://semgrep.dev/orgs/<org_slug>/findings/<numeric-id>
    if re.search(r"semgrep\.dev/orgs/[^/?#]+/findings/\d+(?:[?#]|$)", u, re.IGNORECASE):
        return 100
    if "/issues/" in low:
        return 90
    if "/orgs/" in low and "/findings" in low:
        return 85
    if "/supply-chain" in low and "/orgs/" in low:
        return 75
    if "/orgs/" in low:
        return 40
    return 8


def _collect_portal_url_candidates(d: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for k in _PORTAL_LINK_KEYS:
        u = _coerce_http_url(d.get(k))
        if u:
            found.append(u)
    for block_name in _NESTED_URL_BLOCKS:
        block = d.get(block_name)
        if not isinstance(block, dict):
            continue
        for k, v in block.items():
            kl = str(k).lower()
            if not isinstance(v, str):
                continue
            if "url" in kl or kl.endswith("link") or kl == "href" or kl.endswith("uri"):
                u = _coerce_http_url(v)
                if u:
                    found.append(u)
    deep: list[str] = []
    _deep_collect_semgrep_https(d, deep, depth=0, max_depth=4)
    found.extend(deep)
    # de-dupe preserving order
    seen: set[str] = set()
    out: list[str] = []
    for u in found:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _issue_identifier_for_portal(d: dict[str, Any]) -> str | None:
    for k in ("issue_id", "issueId", "issueID"):
        v = d.get(k)
        if v is None:
            continue
        s = str(v).strip()
        if s:
            return s
    rid = d.get("id")
    if rid is not None:
        s = str(rid).strip()
        if s:
            return s
    return None


def _synthetic_semgrep_finding_url(org_path: str, finding_id: str) -> str:
    """UI shape: ``https://semgrep.dev/orgs/<org_slug>/findings/<id>`` (org slug from ``--org-slug``)."""
    seg = quote(org_path, safe="")
    fid = quote(str(finding_id), safe="")
    return f"https://semgrep.dev/orgs/{seg}/findings/{fid}"


def semgrep_portal_url_for_finding(f: dict[str, Any], *, org_path: str = "-") -> str | None:
    """
    Best link to open this finding in the Semgrep AppSec Platform UI.

    Uses explicit API fields when present, otherwise deep-scans for ``https://semgrep.dev`` links,
    otherwise synthesizes ``/orgs/<org_slug>/findings/<id>`` from ``issueId`` / ``id``.
    Pass your real org slug via ``--org-slug`` so links match the Semgrep UI (not ``-`` if your org
    uses a named slug such as ``ooo_semgrep``).
    """
    d = _flatten_for_url_extract(f)
    candidates = _collect_portal_url_candidates(d)
    best: str | None = None
    best_score = 0
    for u in candidates:
        s = _score_semgrep_portal_url(u)
        if s > best_score:
            best_score = s
            best = u
    if best is not None and best_score >= 40:
        return best
    iid = _issue_identifier_for_portal(d)
    if iid:
        return _synthetic_semgrep_finding_url(org_path, iid)
    if best is not None and best_score > 0:
        return best
    return None


def _line_of_code_url_from_finding(f: dict[str, Any]) -> str | None:
    d = _flatten_for_url_extract(f)
    for k in (
        "line_of_code_url",
        "lineOfCodeUrl",
        "line_of_code_link",
        "lineOfCodeLink",
        "source_url",
        "sourceUrl",
        "code_url",
        "codeUrl",
        "github_url",
        "githubUrl",
        "gitlab_url",
        "gitlabUrl",
        "scm_url",
        "scmUrl",
    ):
        u = _coerce_http_url(d.get(k))
        if u:
            return u
    loc = d.get("location")
    if isinstance(loc, dict):
        for k in ("url", "link", "codeUrl", "code_url", "uri"):
            u = _coerce_http_url(loc.get(k))
            if u:
                return u
    return None


def finding_summary(f: dict[str, Any], *, org_path: str = "-") -> dict[str, Any]:
    loc = f.get("location") or {}
    if not isinstance(loc, dict):
        loc = {}
    rule = f.get("rule") or {}
    if not isinstance(rule, dict):
        rule = {}
    finding_url = semgrep_portal_url_for_finding(f, org_path=org_path)
    return {
        "product": f.get("_semgrep_product", "sast"),
        "id": f.get("id"),
        "ref": _finding_ref(f),
        "severity": _severity(f),
        "rule": rule.get("name") or f.get("rule_name"),
        "path": loc.get("path") or "",
        "line": loc.get("line"),
        "line_of_code_url": _line_of_code_url_from_finding(f),
        "finding_url": finding_url,
        "created_at": f.get("created_at") or f.get("createdAt") or f.get("relevant_since"),
        "updated_at": f.get("updated_at") or f.get("updatedAt"),
    }


def ref_matches_mr(ref: str | None, scm: ScmKind, mr_iid: int) -> bool:
    if not ref:
        return False
    r = ref.strip()
    n = int(mr_iid)
    if scm == ScmKind.GITHUB:
        return bool(re.fullmatch(rf"refs/pull/{n}/(merge|head)", r))
    return bool(re.fullmatch(rf"refs/merge-requests/{n}/(head|merge)", r))


def ref_matches_discovery(
    ref: str | None,
    scm: ScmKind,
    mr_iid: int | None,
    source_branch_ref: str | None,
    branch_only_ref: str | None = None,
) -> bool:
    if branch_only_ref is not None:
        return canonical_ref_name(ref) == canonical_ref_name(branch_only_ref)
    if mr_iid is not None and ref_matches_mr(ref, scm, mr_iid):
        return True
    if source_branch_ref:
        if canonical_ref_name(ref) == canonical_ref_name(source_branch_ref):
            return True
    return False


def _coerce_mr_iid(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def finding_linked_mr_iid(row: dict[str, Any]) -> int | None:
    """
    Best-effort MR/PR identifier from a Findings or Secrets API row (field names vary by Semgrep version).
    """
    explicit_keys = (
        "pull_request_id",
        "pullRequestId",
        "merge_request_iid",
        "mergeRequestIid",
        "mergeRequestIID",
        "merge_request_id",
        "mergeRequestId",
        "mr_iid",
        "mrIid",
    )
    for k in explicit_keys:
        i = _coerce_mr_iid(row.get(k))
        if i is not None:
            return i
    nested_names = (
        "triage",
        "source",
        "scan",
        "pullRequest",
        "pull_request",
        "mergeRequest",
        "repository",
        "scm",
    )
    for nn in nested_names:
        block = row.get(nn)
        if isinstance(block, dict):
            for k in explicit_keys:
                i = _coerce_mr_iid(block.get(k))
                if i is not None:
                    return i
    mr = row.get("mergeRequest") or row.get("merge_request")
    if isinstance(mr, dict):
        for k in ("iid", "iId", "mergeRequestIid", "merge_request_iid"):
            i = _coerce_mr_iid(mr.get(k))
            if i is not None:
                return i
    pr = row.get("pullRequest") or row.get("pull_request")
    if isinstance(pr, dict):
        for k in ("number", "pullRequestNumber", "pull_request_number"):
            i = _coerce_mr_iid(pr.get(k))
            if i is not None:
                return i
    return None


def discovery_row_matches_mr(
    row: dict[str, Any],
    *,
    ref: str | None,
    scm: ScmKind,
    mr_iid: int | None,
    source_branch_ref: str | None,
    branch_only_ref: str | None,
) -> bool:
    """Repo-wide discovery: keep row if ref matches MR mode, or payload links to this MR/PR."""
    if ref_matches_discovery(ref, scm, mr_iid, source_branch_ref, branch_only_ref):
        return True
    if mr_iid is None:
        return False
    linked = finding_linked_mr_iid(row)
    return linked is not None and linked == int(mr_iid)


def why_row_not_matched(
    row: dict[str, Any],
    *,
    ref: str | None,
    scm: ScmKind,
    mr_iid: int | None,
    source_branch_ref: str | None,
    branch_only_ref: str | None,
) -> str:
    """Human-readable reason ``discovery_row_matches_mr`` is false (for debug)."""
    parts: list[str] = []
    if branch_only_ref is not None:
        parts.append(
            f"branch_only want canonical={canonical_ref_name(branch_only_ref)!r} "
            f"row_ref={ref!r} canonical={canonical_ref_name(ref)!r}"
        )
    elif mr_iid is not None:
        parts.append(
            f"mr_iid={mr_iid} ref_matches_mr={ref_matches_mr(ref, scm, mr_iid)} "
            f"source_branch_ref={source_branch_ref!r} row_ref={ref!r} "
            f"canonical_row={canonical_ref_name(ref)!r} canonical_src={canonical_ref_name(source_branch_ref)!r}"
        )
        linked = finding_linked_mr_iid(row)
        parts.append(f"finding_linked_mr_iid={linked}")
    else:
        parts.append("no mr_iid and no branch_only_ref")
    return " | ".join(parts)


@dataclass
class AggregateResult:
    total_unique: int
    by_ref: Counter[str]
    by_severity: Counter[str]
    by_product: Counter[str]
    top_rules: list[tuple[str, int]]
    refs_seen: set[str]
    finding_ids: set[str] = field(default_factory=set)


def _merge_into(bucket: dict[str, dict[str, Any]], rows: list[dict[str, Any]]) -> None:
    for f in rows:
        k = str(f.get("_merge_key") or f"id:{f.get('id')}")
        if k not in bucket:
            bucket[k] = f


def build_aggregate(rows: list[dict[str, Any]]) -> AggregateResult:
    by_ref: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    by_product: Counter[str] = Counter()
    by_rule: Counter[str] = Counter()
    refs_seen: set[str] = set()
    ids: set[str] = set()

    for f in rows:
        k = str(f.get("_merge_key") or f"id:{f.get('id')}")
        if k in ids:
            continue
        ids.add(k)
        ref = _finding_ref(f) or "(no ref)"
        refs_seen.add(ref)
        by_ref[ref] += 1
        by_severity[_severity(f)] += 1
        by_product[str(f.get("_semgrep_product") or "unknown")] += 1
        by_rule[_rule_name(f)] += 1

    top_rules = by_rule.most_common(15)
    return AggregateResult(
        total_unique=len(ids),
        by_ref=by_ref,
        by_severity=by_severity,
        by_product=by_product,
        top_rules=top_rules,
        refs_seen=refs_seen,
        finding_ids=ids,
    )


def aggregate_mr_historical(
    list_findings: Callable[..., dict[str, Any]],
    *,
    deployment_slug: str,
    deployment_id: int,
    project: str,
    scm: ScmKind,
    mr_iid: int | None,
    since_epoch: float | None,
    until_epoch: float | None = None,
    candidate_refs: list[str],
    dedup: bool = False,
    discover_repo_refs: bool = True,
    discover_max_findings: int = 25_000,
    source_branch_ref: str | None = None,
    branch_only_ref: str | None = None,
    issue_types: tuple[str, ...] = DEFAULT_ISSUE_TYPES,
    include_secrets: bool = True,
    list_secrets: Callable[..., dict[str, Any]] | None = None,
    repository_ids: list[int] | None = None,
) -> tuple[AggregateResult, list[dict[str, Any]], bool]:
    merged: dict[str, dict[str, Any]] = {}
    discover_truncated = False
    repo_query: list[str] | None = None if repository_ids else [project]
    repo_fallback_names: list[str] | None = [project] if repository_ids else None

    if debug_log.enabled():
        debug_log.line(
            "aggregate_mr_historical: start "
            f"deployment_slug={deployment_slug!r} project={project!r} scm={scm.value} "
            f"mr_iid={mr_iid!r} source_branch_ref={source_branch_ref!r} branch_only_ref={branch_only_ref!r} "
            f"since_epoch={since_epoch!r} until_epoch={until_epoch!r} "
            f"discover_repo_refs={discover_repo_refs} discover_max_findings={discover_max_findings} "
            f"dedup={dedup} issue_types={issue_types!r} repository_ids={repository_ids!r} "
            f"include_secrets={include_secrets}"
        )

    # Default: pull *all* SAST/SCA rows for this repo in the API time window (no ref=), then keep
    # rows that match the MR/branch client-side. Avoids ref-string mismatches with ListFindings.
    if discover_repo_refs:
        cap: int | None = None if discover_max_findings <= 0 else discover_max_findings
        raw, discover_truncated = paginate_no_ref_multiproduct(
            list_findings,
            deployment_slug=deployment_slug,
            repos=repo_query,
            since_epoch=since_epoch,
            dedup=dedup,
            issue_types=issue_types,
            page_size=_MAX_PAGE,
            max_rows=cap,
            repository_ids=repository_ids,
            repo_fallback_names=repo_fallback_names,
        )
        reason_counts: Counter[str] = Counter()
        if debug_log.enabled():
            ref_hist = Counter[str]()
            for f in raw:
                r = _finding_ref(f) or "(no ref)"
                ref_hist["(no ref)" if r == "(no ref)" else canonical_ref_name(r)] += 1
            top_refs = ref_hist.most_common(25)
            debug_log.line(
                f"repo-wide SAST/SCA raw_rows={len(raw)} truncated={discover_truncated} max_rows_cap={cap!r}"
            )
            debug_log.line(f"  ref histogram (canonical, top 25): {top_refs!r}")
        matched_n = 0
        for f in raw:
            ref = _finding_ref(f)
            if discovery_row_matches_mr(
                f,
                ref=ref,
                scm=scm,
                mr_iid=mr_iid,
                source_branch_ref=source_branch_ref,
                branch_only_ref=branch_only_ref,
            ):
                matched_n += 1
                _merge_into(merged, [f])
            elif debug_log.enabled():
                reason_counts[
                    why_row_not_matched(
                        f,
                        ref=ref,
                        scm=scm,
                        mr_iid=mr_iid,
                        source_branch_ref=source_branch_ref,
                        branch_only_ref=branch_only_ref,
                    )
                ] += 1
        if debug_log.enabled():
            debug_log.line(
                f"discovery filter: matched={matched_n} rejected={len(raw) - matched_n} "
                f"unique_rejection_reasons={len(reason_counts)}"
            )
            for reason, c in reason_counts.most_common(12):
                debug_log.line(f"  reject x{c}: {reason[:500]}")
    else:
        if debug_log.enabled():
            debug_log.line(f"per-ref mode: candidate_refs={candidate_refs!r}")
        for ref in candidate_refs:
            rows = paginate_ref_multiproduct(
                list_findings,
                deployment_slug=deployment_slug,
                repos=repo_query,
                ref=ref,
                since_epoch=since_epoch,
                dedup=dedup,
                issue_types=issue_types,
                page_size=_MAX_PAGE,
                repository_ids=repository_ids,
                repo_fallback_names=repo_fallback_names,
            )
            if debug_log.enabled():
                debug_log.line(f"  ref={ref!r} rows_fetched={len(rows)}")
            _merge_into(merged, rows)

    if include_secrets and list_secrets is not None:
        sec_since = since_epoch_to_secrets_iso(since_epoch)
        secrets_cap = 100_000 if discover_max_findings <= 0 else min(discover_max_findings, 100_000)

        def keep_secret_row(sec: dict[str, Any]) -> bool:
            ref_s = _finding_ref(sec)
            return discovery_row_matches_mr(
                sec,
                ref=ref_s,
                scm=scm,
                mr_iid=mr_iid,
                source_branch_ref=source_branch_ref,
                branch_only_ref=branch_only_ref,
            )

        if debug_log.enabled():
            debug_log.line(f"secrets pagination: max_rows={secrets_cap} since_iso={sec_since!r}")
        sec_rows, sec_trunc = paginate_secrets_matching(
            list_secrets,
            deployment_id=deployment_id,
            project=project,
            since_iso=sec_since,
            keep_row=keep_secret_row,
            max_rows=secrets_cap,
        )
        if debug_log.enabled():
            debug_log.line(f"secrets kept after filter: {len(sec_rows)} truncated={sec_trunc}")
        _merge_into(merged, sec_rows)
        discover_truncated = discover_truncated or sec_trunc

    if debug_log.enabled():
        debug_log.line(f"after merge (pre-until): unique_keys={len(merged)}")
    rows_out = filter_findings_by_until(list(merged.values()), until_epoch=until_epoch)
    agg_result = build_aggregate(rows_out)
    if debug_log.enabled():
        debug_log.line(
            f"aggregate_mr_historical: done rows_out={len(rows_out)} total_unique={agg_result.total_unique} "
            f"discover_truncated={discover_truncated}"
        )
    return agg_result, rows_out, discover_truncated


def aggregate_result_to_jsonable(result: AggregateResult) -> dict[str, Any]:
    return {
        "total_unique_findings": result.total_unique,
        "by_product": dict(result.by_product.most_common()),
        "by_ref": dict(result.by_ref.most_common()),
        "by_severity": dict(result.by_severity.most_common()),
        "top_rules": [{"rule": n, "count": c} for n, c in result.top_rules],
        "refs_seen": sorted(result.refs_seen),
    }


def write_aggregate_json(path: str, payload: dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def count_findings_all_issue_types(
    list_findings: Callable[..., dict[str, Any]],
    deployment_slug: str,
    *,
    repos: list[str] | None = None,
    ref: str | None,
    since_epoch: float | None,
    page: int,
    page_size: int,
    dedup: bool,
    issue_types: tuple[str, ...],
    repository_ids: list[int] | None = None,
    repo_fallback_names: list[str] | None = None,
) -> int:
    total = 0
    for it in issue_types:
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
        total += len(extract_findings_rows(resp, it))
    return total


def count_secrets_first_page(
    list_secrets: Callable[..., dict[str, Any]],
    deployment_id: int,
    *,
    project: str,
    since_iso: str | None,
    keep_row: Callable[[dict[str, Any]], bool],
) -> int:
    data = list_secrets(deployment_id, limit=100, since=since_iso)
    n = 0
    for sec in data.get("findings") or []:
        repo = (sec.get("repository") or {}).get("name")
        if repo and project and repo.strip().lower() != project.strip().lower():
            continue
        if keep_row(sec):
            n += 1
    return n
