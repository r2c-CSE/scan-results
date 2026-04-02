#!/usr/bin/env python3
"""
CLI: collect Semgrep findings (SAST, SCA, secrets) for an MR or branch and write an HTML report.

Requires Semgrep Team or Enterprise API token (see README).
"""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aggregate_mr_findings import (
    aggregate_mr_historical,
    aggregate_result_to_jsonable,
    write_aggregate_json,
)
from cli_term import configure_output, err, out
import debug_log
from findings_multiproduct import (
    DEFAULT_ISSUE_TYPES,
    ISSUE_SAST,
    ISSUE_SCA,
    since_epoch_to_secrets_iso,
)
from parse_input import ParsedTarget, parse_mr_url, resolve_scm
from ref_candidates import normalize_branch_ref, ref_candidates
from report_export import (
    build_run_report,
    flatten_scan_detail_for_report,
    write_report_html,
    write_report_json,
)
from semgrep_client import Deployment, Project, SemgrepClient


def _issue_types_and_secrets(products: str) -> tuple[tuple[str, ...], bool]:
    if products == "all":
        return DEFAULT_ISSUE_TYPES, True
    if products == "code":
        return DEFAULT_ISSUE_TYPES, False
    if products == "sast":
        return (ISSUE_SAST,), False
    if products == "sca":
        return (ISSUE_SCA,), False
    if products == "secrets":
        return (), True
    raise ValueError(products)


EXIT_USAGE = 2
EXIT_NOT_FOUND = 3

# scans/search only allows `since` strictly inside the last ~30 days; exactly 30 days is rejected.
SCAN_SEARCH_SINCE_DAYS = 29

# Lower bound when the user opts into a bounded window (--no-all-time) without passing --since-years.
DEFAULT_BOUNDED_SINCE_YEARS = 3.0


@dataclass(frozen=True)
class ScanLookupResult:
    scan_id: int | None = None
    api_error: str | None = None
    scan_detail: dict[str, Any] | None = None


def _env_token() -> str | None:
    return os.environ.get("SEMGREP_APP_TOKEN") or os.environ.get("SEMGREP_API_TOKEN")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Given an MR/PR URL, or project + MR, or project + branch, fetch Semgrep findings "
            "(SAST, SCA, secrets by default) and write an HTML report. "
            "Adjust products; Findings/Secrets default to full history (see --no-all-time / --since-years)."
        )
    )
    p.add_argument("url", nargs="?", default=None, help="GitHub PR or GitLab MR URL (optional if using --project)")
    p.add_argument("--project", help="Semgrep project name, typically owner/repo (required without url)")
    p.add_argument("--mr", type=int, help="Merge or pull request number")
    p.add_argument("--branch", help="Branch name or full ref (refs/heads/...)")
    p.add_argument(
        "--source-branch",
        metavar="NAME",
        help=(
            "With MR/PR: Git source branch. Semgrep often stores findings on refs/heads/<branch> "
            "instead of refs/merge-requests/<iid>/head."
        ),
    )
    p.add_argument(
        "--scm",
        choices=("auto", "github", "gitlab"),
        default="auto",
        help=(
            "SCM for MR ref patterns: from a PR/MR URL this is inferred. "
            "With --project + --mr only, auto means GitHub — use --scm gitlab for GitLab."
        ),
    )
    p.add_argument(
        "--org-slug",
        default=None,
        metavar="SLUG",
        help=(
            "Your Semgrep org slug (e.g. ooo_semgrep). Used for extra UI links and for synthesized "
            "per-finding URLs (https://semgrep.dev/orgs/<slug>/findings/<id>); without it, '-' is used "
            "and those links may 404."
        ),
    )
    p.add_argument(
        "--deployment-slug",
        default=os.environ.get("SEMGREP_DEPLOYMENT_SLUG"),
        help="Deployment slug (or set SEMGREP_DEPLOYMENT_SLUG)",
    )
    p.add_argument(
        "--since-years",
        type=float,
        default=None,
        metavar="N",
        help=(
            "With a bounded window: start N years before --until-date (or before now). "
            f"Default with --no-all-time only: {DEFAULT_BOUNDED_SINCE_YEARS:g} years. Ignored if --since-date is set."
        ),
    )
    p.add_argument(
        "--since-date",
        metavar="DATE",
        help="Start of window as YYYY-MM-DD or ISO-8601 (UTC). Overrides --since-years.",
    )
    p.add_argument(
        "--until-date",
        metavar="DATE",
        help="End of window as YYYY-MM-DD or ISO-8601 (UTC). Default: now. Findings after this are dropped when timestamps exist.",
    )
    p.add_argument(
        "--all-time",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Do not send `since` to Findings/Secrets (default: on — full history; can be slower). "
            "Use --no-all-time for a bounded window. Still respects --until-date when set."
        ),
    )
    p.add_argument(
        "--scan-search",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Look up a recent CI scan (~30 days) for this MR (default: on when an MR number is present).",
    )
    p.add_argument(
        "--products",
        choices=("all", "code", "sast", "sca", "secrets"),
        default="all",
        help="Products to include: all=SAST+SCA+secrets (default), code=SAST+SCA only, or one product.",
    )
    p.add_argument(
        "--aggregate-findings",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Paginate Findings/Secrets for this MR or branch (default: on).",
    )
    p.add_argument(
        "--no-repo-discover",
        action="store_true",
        help=(
            "With aggregate: only query explicit candidate refs (no full-repo list). Faster but easy to miss "
            "findings if Semgrep stored them under a different ref string."
        ),
    )
    p.add_argument(
        "--dedup",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "Pass dedup=true to the Findings API (cross-ref dedup; can match org-wide UI totals). "
            "Default false matches the API default and usually works better for a single branch/MR."
        ),
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Print extra Findings API probe results on stderr (counts per ref/since; use when results are empty).",
    )
    p.add_argument(
        "--discover-max-findings",
        type=int,
        default=0,
        metavar="N",
        help=(
            "Max rows to pull per product when listing all refs for the repo (0 = no cap, full pagination). "
            "Set a positive limit if the repo is huge."
        ),
    )
    p.add_argument("--aggregate-json-out", metavar="PATH", help="Write aggregate summary JSON to PATH.")
    p.add_argument(
        "--output-json",
        metavar="PATH",
        help="Optional: write full run report as indented JSON.",
    )
    p.add_argument(
        "--output-html",
        default="semgrep-report.html",
        metavar="PATH",
        help="HTML report path (default: semgrep-report.html).",
    )
    p.add_argument(
        "--no-html",
        action="store_true",
        help="Do not write an HTML report (stdout summary only).",
    )
    p.add_argument(
        "--report-findings-limit",
        type=int,
        default=500,
        metavar="N",
        help="Max findings rows listed in JSON/HTML (default: 500).",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors (still respects NO_COLOR in the environment).",
    )
    p.add_argument(
        "--debug",
        action="store_true",
        help="Log every Findings/Secrets HTTP call, pagination step, and aggregate filter (stderr).",
    )
    p.add_argument(
        "--debug-log",
        metavar="PATH",
        help="Also write the --debug trace to PATH (enables debug if set).",
    )
    return p.parse_args(argv)


def _resolve_target(args: argparse.Namespace) -> ParsedTarget:
    if args.url:
        if args.project or args.mr is not None or args.branch:
            err.fatal("Do not combine url with --project / --mr / --branch")
            raise SystemExit(EXIT_USAGE)
        return parse_mr_url(args.url)
    if not args.project:
        err.fatal("Provide a MR/PR url or --project")
        raise SystemExit(EXIT_USAGE)
    if args.mr is not None and args.branch:
        err.fatal("Use only one of --mr or --branch with --project")
        raise SystemExit(EXIT_USAGE)
    if args.mr is None and not args.branch:
        err.fatal("With --project, pass either --mr or --branch")
        raise SystemExit(EXIT_USAGE)
    if args.mr is not None:
        return ParsedTarget(project=args.project.strip(), mr_iid=args.mr, branch=None, scm=None)
    return ParsedTarget(project=args.project.strip(), mr_iid=None, branch=args.branch, scm=None)


def _pick_deployment(slug: str | None, items: list[Deployment]) -> Deployment:
    if slug:
        for d in items:
            if d.slug == slug:
                return d
        err.fatal(f"No deployment with slug {slug!r}. Available: {[d.slug for d in items]}")
        raise SystemExit(EXIT_NOT_FOUND)
    if len(items) == 1:
        return items[0]
    err.fatal(
        "Multiple deployments; set --deployment-slug or SEMGREP_DEPLOYMENT_SLUG to one of: "
        + ", ".join(d.slug for d in items)
    )
    raise SystemExit(EXIT_USAGE)


def _find_project(projects: list[Project], name: str) -> Project | None:
    for p in projects:
        if p.name == name:
            return p
    nl = name.lower()
    for p in projects:
        if p.name.lower() == nl:
            return p
    return None


def _parse_user_instant(s: str, *, end_of_day: bool) -> datetime:
    """Parse ``YYYY-MM-DD`` (UTC day bounds) or ISO-8601 datetime."""
    s = s.strip()
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        base = datetime.fromisoformat(s)
        dt = datetime(base.year, base.month, base.day, tzinfo=timezone.utc)
        if end_of_day:
            return dt.replace(hour=23, minute=59, second=59, microsecond=999_999)
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)
    norm = s.replace("Z", "+00:00") if s.endswith("Z") else s
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _branch_from_scan_detail(detail: dict[str, Any] | None) -> str | None:
    """CI scan JSON often carries the Git branch Semgrep scanned (under meta.branch, etc.)."""
    if not detail:
        return None
    meta = detail.get("meta") or detail.get("Meta") or {}
    if isinstance(meta, dict):
        for k in ("branch", "Branch", "source_branch", "sourceBranch", "head_branch", "headBranch"):
            v = meta.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    for k in ("branch", "Branch"):
        v = detail.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _find_matching_scan(
    client: SemgrepClient,
    deployment_id: int,
    repository_id: int,
    mr_iid: int,
) -> ScanLookupResult:
    since_dt = datetime.now(timezone.utc) - timedelta(days=SCAN_SEARCH_SINCE_DAYS)
    since_iso = since_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    cursor: str | None = None
    if debug_log.enabled():
        debug_log.line(
            f"scan search: deployment_id={deployment_id} repository_id={repository_id} "
            f"mr_iid={mr_iid} since={since_iso!r}"
        )
    page_i = 0
    for _ in range(500):
        try:
            resp = client.search_scans(
                deployment_id,
                repository_id=repository_id,
                since_iso=since_iso,
                limit=100,
                cursor=cursor,
            )
        except Exception as e:
            if debug_log.enabled():
                debug_log.line(f"scan search HTTP error: {e!r}")
            return ScanLookupResult(api_error=str(e))

        scans = resp.get("scans") or []
        if debug_log.enabled():
            debug_log.line(
                f"scan search page={page_i} batch={len(scans)} cursor_in={cursor!r} cursor_out={resp.get('cursor')!r}"
            )
        for s in scans:
            sid = int(s["id"])
            try:
                detail = client.get_scan(deployment_id, sid)
            except Exception:
                continue
            meta = detail.get("meta") or detail.get("Meta") or {}
            pr = meta.get("pull_request_id")
            if pr is None:
                pr = meta.get("pullRequestId")
            if pr is not None and str(pr).strip() == str(mr_iid):
                d = detail if isinstance(detail, dict) else None
                if debug_log.enabled():
                    debug_log.line(f"scan match: scan_id={sid} pull_request_id={pr!r}")
                return ScanLookupResult(scan_id=sid, scan_detail=d)

        cursor = resp.get("cursor")
        page_i += 1
        if not cursor or not scans:
            if debug_log.enabled():
                debug_log.line("scan search exhausted (no cursor or empty batch)")
            break
    return ScanLookupResult()


def _verbose_findings_probe(
    client: SemgrepClient,
    deployment_slug: str,
    repo_api: str,
    repository_ids: list[int],
    issue_types: tuple[str, ...],
    candidates: list[str],
    since: float | None,
    dedup: bool,
) -> None:
    """Explain empty results: repo scope, since filter, ref strings, dedup."""
    from findings_multiproduct import extract_findings_rows

    err.section("Diagnostics (--verbose)")
    err.muted(
        f"Findings API: repository_ids={repository_ids} (canonical name {repo_api!r}; "
        "ListFindings applies since= against relevant_since per API docs)"
    )
    for it in issue_types:
        r = client.list_findings(
            deployment_slug,
            repos=None,
            repository_ids=repository_ids,
            ref=None,
            since_epoch=None,
            page=0,
            page_size=100,
            dedup=False,
            issue_type=it,
            repo_fallback_names=[repo_api],
        )
        rows = extract_findings_rows(r, it)
        err.kv(f"Snapshot page 0 ({it})", f"{len(rows)} rows (no ref, no since, dedup=false)")
        if rows:
            sample = rows[0].get("ref")
            err.muted(f"  first row ref field: {sample!r}", indent=4)
    if since is not None:
        for it in issue_types:
            r = client.list_findings(
                deployment_slug,
                repos=None,
                repository_ids=repository_ids,
                ref=None,
                since_epoch=since,
                page=0,
                page_size=100,
                dedup=False,
                issue_type=it,
                repo_fallback_names=[repo_api],
            )
            n = len(extract_findings_rows(r, it))
            err.kv(f"With your since ({it})", f"{n} rows (no ref)")
    for cref in candidates[:8]:
        r = client.list_findings(
            deployment_slug,
            repos=None,
            repository_ids=repository_ids,
            ref=cref,
            since_epoch=since,
            page=0,
            page_size=100,
            dedup=False,
            issue_type="sast",
            repo_fallback_names=[repo_api],
        )
        n = len(extract_findings_rows(r, "sast"))
        err.muted(f"SAST page0 ref={cref!r} since={'set' if since is not None else 'none'} → {n} rows")
    if dedup and candidates:
        r = client.list_findings(
            deployment_slug,
            repos=None,
            repository_ids=repository_ids,
            ref=candidates[0],
            since_epoch=since,
            page=0,
            page_size=100,
            dedup=True,
            issue_type="sast",
            repo_fallback_names=[repo_api],
        )
        n = len(extract_findings_rows(r, "sast"))
        err.muted(f"SAST same as first candidate but dedup=true → {n} rows (compare to dedup=false above)")


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    debug_log.configure(enabled=args.debug, log_path=args.debug_log)
    try:
        _main_body(args)
    finally:
        debug_log.shutdown()


def _main_body(args: argparse.Namespace) -> None:
    configure_output(no_color=args.no_color)

    token = _env_token()
    if not token:
        err.fatal("Set SEMGREP_APP_TOKEN or SEMGREP_API_TOKEN.")
        raise SystemExit(EXIT_USAGE)

    target = _resolve_target(args)
    scm = resolve_scm(args.scm, target)
    sb_raw = args.source_branch.strip() if args.source_branch else None
    if target.mr_iid is not None:
        candidates = ref_candidates(scm, mr_iid=target.mr_iid, source_branch_for_mr=sb_raw)
    elif target.branch is not None:
        candidates = ref_candidates(None, branch=target.branch)
    else:
        raise SystemExit(EXIT_USAGE)

    if args.since_date:
        err.info("Note: --since-date set; ignoring --since-years for the lower bound.")

    explicit_until = args.until_date is not None
    until_dt = (
        _parse_user_instant(args.until_date, end_of_day=True) if args.until_date else datetime.now(timezone.utc)
    )
    until_epoch_filter: float | None

    since_years_effective: float | None
    since_dt: datetime | None
    # Default: full history (no `since` on APIs). Bounded when --since-date, --since-years, or --no-all-time.
    if args.since_date:
        until_epoch_filter = until_dt.timestamp()
        since_dt = _parse_user_instant(args.since_date, end_of_day=False)
        since = since_dt.timestamp()
        since_years_effective = None
    elif args.since_years is not None:
        until_epoch_filter = until_dt.timestamp()
        since_years_effective = float(args.since_years)
        since_dt = until_dt - timedelta(days=365.25 * since_years_effective)
        since = since_dt.timestamp()
    elif not args.all_time:
        until_epoch_filter = until_dt.timestamp()
        since_years_effective = DEFAULT_BOUNDED_SINCE_YEARS
        since_dt = until_dt - timedelta(days=365.25 * since_years_effective)
        since = since_dt.timestamp()
    else:
        since = None
        since_years_effective = None
        since_dt = None
        until_epoch_filter = until_dt.timestamp() if explicit_until else None

    since_years_applied_report: float | None = None
    if since is not None and until_epoch_filter is not None:
        since_years_applied_report = (until_epoch_filter - since) / (365.25 * 24 * 3600)

    since_years_requested_for_report: float | None
    if since is None:
        since_years_requested_for_report = None
    elif args.since_date:
        since_years_requested_for_report = None
    elif args.since_years is not None:
        since_years_requested_for_report = float(args.since_years)
    else:
        since_years_requested_for_report = DEFAULT_BOUNDED_SINCE_YEARS

    if debug_log.enabled():
        debug_log.line(
            f"window: since_epoch={since!r} until_epoch_filter={until_epoch_filter!r} "
            f"scm={scm.value} ref_candidates={candidates!r}"
        )

    if args.aggregate_findings and target.mr_iid is None and target.branch is None:
        err.fatal("--aggregate-findings needs an MR/PR URL, or --project with --mr or --branch.")
        raise SystemExit(EXIT_USAGE)
    if args.no_repo_discover and not args.aggregate_findings:
        err.fatal("--no-repo-discover only applies with --aggregate-findings.")
        raise SystemExit(EXIT_USAGE)
    if args.source_branch and target.mr_iid is None:
        err.fatal("--source-branch requires an MR (use --mr or a MR/PR URL).")
        raise SystemExit(EXIT_USAGE)
    if args.source_branch and target.branch is not None:
        err.fatal("Do not combine --source-branch with branch-only mode (--branch).")
        raise SystemExit(EXIT_USAGE)
    if args.report_findings_limit < 0:
        err.fatal("--report-findings-limit must be >= 0.")
        raise SystemExit(EXIT_USAGE)

    if debug_log.enabled():
        debug_log.line(
            "run: "
            f"url={args.url!r} project={args.project!r} mr={args.mr!r} branch={args.branch!r} "
            f"source_branch={args.source_branch!r} scm={args.scm!r} products={args.products!r} "
            f"all_time={args.all_time} since_date={args.since_date!r} until_date={args.until_date!r} "
            f"since_years={args.since_years!r} since_effective_all_time={since is None!r} aggregate_findings={args.aggregate_findings} "
            f"no_repo_discover={args.no_repo_discover} dedup={args.dedup} "
            f"discover_max_findings={args.discover_max_findings} scan_search={args.scan_search!r}"
        )

    html_out: str | None = None if args.no_html else args.output_html
    do_scan_search = args.scan_search if args.scan_search is not None else (target.mr_iid is not None)

    timeout = 180.0 if args.aggregate_findings else 60.0
    with SemgrepClient(token, timeout=timeout) as client:
        deployments = client.list_deployments()
        if not deployments:
            err.fatal("No deployments visible to this token.")
            raise SystemExit(EXIT_NOT_FOUND)

        dep = _pick_deployment(args.deployment_slug, deployments)
        projects = client.list_projects(dep.slug)
        proj = _find_project(projects, target.project)
        if not proj:
            err.fatal(f"Project {target.project!r} not found in deployment {dep.slug!r}.")
            raise SystemExit(EXIT_NOT_FOUND)

        repo_api = proj.name
        repository_ids = [proj.id]
        err.muted(
            f"Resolved deployment {dep.slug!r} (id={dep.id}); "
            f"input project {target.project!r} → API name {repo_api!r} (id={proj.id})"
        )

        warnings: list[str] = []
        agg = None
        agg_rows: list[dict[str, Any]] = []
        disc_trunc = False
        repo_wide_url: str | None = None

        inferred_mr_branch: str | None = None
        scan_lookup: ScanLookupResult | None = None
        scan_matched_url: str | None = None
        scan_matched_fields: list[dict[str, str]] | None = None
        scan_status = "skipped"
        scan_error: str | None = None

        if target.mr_iid is not None and do_scan_search:
            err.step("Looking up recent CI scan history (~30 days) for this MR…")
            scan_lookup = _find_matching_scan(client, dep.id, proj.id, target.mr_iid)
            inferred_mr_branch = _branch_from_scan_detail(scan_lookup.scan_detail)
            if sb_raw is None and inferred_mr_branch:
                candidates = ref_candidates(
                    scm, mr_iid=target.mr_iid, source_branch_for_mr=inferred_mr_branch
                )
                err.muted(f"Inferred source branch from scan metadata: {inferred_mr_branch}")
            if scan_lookup.scan_id is not None:
                scan_matched_url = SemgrepClient.scan_api_url(dep.id, scan_lookup.scan_id)
                scan_status = "matched"
                scan_matched_fields = flatten_scan_detail_for_report(scan_lookup.scan_detail)
                err.ok("Matched CI scan (≤30d window)")
                err.kv("Scan API", scan_matched_url)
            elif scan_lookup.api_error is not None:
                scan_status = "error"
                scan_error = scan_lookup.api_error
                err.warn(
                    "Scan lookup failed (scans/search). Use --no-scan-search to skip. "
                    f"Error: {scan_lookup.api_error}"
                )
            else:
                scan_status = "no_match"
                err.warn(
                    f"No CI scan in ~30 days matched meta.pull_request_id to MR {target.mr_iid}."
                )

        source_branch_ref: str | None = (
            normalize_branch_ref(sb_raw)
            if sb_raw
            else (normalize_branch_ref(inferred_mr_branch) if inferred_mr_branch else None)
        )
        branch_only_ref: str | None = (
            normalize_branch_ref(target.branch) if target.branch is not None else None
        )
        issue_types, include_secrets = _issue_types_and_secrets(args.products)
        dedup = args.dedup
        discover_repo_refs = args.aggregate_findings and not args.no_repo_discover
        sec_since = since_epoch_to_secrets_iso(since) if include_secrets else None

        # Sample ref for printed API URLs (aggregate fetches all refs for the repo, then filters by MR/branch).
        chosen_ref: str | None = None
        if source_branch_ref and source_branch_ref in candidates:
            chosen_ref = source_branch_ref
        elif candidates:
            chosen_ref = candidates[0]

        if chosen_ref is None and candidates:
            chosen_ref = candidates[0]

        if debug_log.enabled():
            debug_log.line(
                f"aggregate_inputs: repo_api={repo_api!r} repository_ids={repository_ids} "
                f"source_branch_ref={source_branch_ref!r} branch_only_ref={branch_only_ref!r} "
                f"candidates={candidates!r} discover_repo_refs={discover_repo_refs} chosen_ref={chosen_ref!r} "
                f"inferred_mr_branch={inferred_mr_branch!r} scan_status={scan_status!r}"
            )

        if args.verbose:
            _verbose_findings_probe(
                client,
                dep.slug,
                repo_api,
                repository_ids,
                issue_types,
                candidates,
                since,
                dedup,
            )

        api_url = SemgrepClient.findings_api_url(
            dep.slug,
            repos=None,
            ref=chosen_ref,
            since_epoch=since,
            page=0,
            page_size=100,
            dedup=dedup,
            issue_type=ISSUE_SAST,
            repository_ids=repository_ids,
        )
        findings_api_by_issue_type: dict[str, str] = {}
        for it in issue_types:
            findings_api_by_issue_type[it] = SemgrepClient.findings_api_url(
                dep.slug,
                repos=None,
                ref=chosen_ref,
                since_epoch=since,
                page=0,
                page_size=100,
                dedup=dedup,
                issue_type=it,
                repository_ids=repository_ids,
            )
        secrets_api_print: str | None = None
        if include_secrets:
            secrets_api_print = SemgrepClient.secrets_api_url(dep.id, limit=100, since_iso=sec_since)

        out.section("Semgrep Code — links (open in browser)")
        out.subhead("Web UI")
        out.kv("Default org", "https://semgrep.dev/orgs/-/findings")
        if args.org_slug:
            out.kv("Org slug", f"https://semgrep.dev/orgs/{args.org_slug}/findings")
        out.subhead("Findings API (JSON; same filters as UI)")
        for it, u in findings_api_by_issue_type.items():
            out.product_link(it, u)
        if secrets_api_print:
            out.product_link("secrets", secrets_api_print)
        out.kv("Sample ref in URLs", chosen_ref or "—")
        out.kv("Deployment", f"{dep.slug} (id={dep.id})")
        out.kv("Project (API)", f"{repo_api} (id={proj.id})")
        if repo_api != target.project.strip():
            out.kv("Project (from URL / CLI)", target.project)

        if args.aggregate_findings:
            err.step(
                "Aggregating: fetching SAST/SCA for the whole repository in the time window, "
                "then filtering to this MR/branch (secrets paginated separately)…"
            )
            list_sec = client.list_secrets if include_secrets else None
            agg, agg_rows, disc_trunc = aggregate_mr_historical(
                client.list_findings,
                deployment_slug=dep.slug,
                deployment_id=dep.id,
                project=repo_api,
                scm=scm,
                mr_iid=target.mr_iid,
                since_epoch=since,
                until_epoch=until_epoch_filter,
                candidate_refs=candidates,
                dedup=dedup,
                discover_repo_refs=discover_repo_refs,
                discover_max_findings=args.discover_max_findings,
                source_branch_ref=source_branch_ref,
                branch_only_ref=branch_only_ref,
                issue_types=issue_types,
                include_secrets=include_secrets,
                list_secrets=list_sec,
                repository_ids=repository_ids,
            )
            since_label = "all time (no since filter)" if since is None else datetime.fromtimestamp(
                since, tz=timezone.utc
            ).isoformat()
            err.section("Aggregate (Findings + Secrets APIs)")
            err.muted(
                "Rows = full-repo SAST/SCA in the API window, filtered to this MR/branch (unless --no-repo-discover)."
            )
            err.kv("Since", since_label)
            err.kv(
                "Products",
                f"{args.products} (issue_types={list(issue_types)!r}, secrets={include_secrets})",
            )
            err.kv("Unique rows (by id per product)", str(agg.total_unique))
            if agg.total_unique == 0:
                err.info(
                    "No rows matched filters. Re-run with --verbose for per-ref API row counts, "
                    "or --debug / --debug-log for full HTTP + filter trace."
                )
                if target.mr_iid is not None and args.scm == "auto" and not args.url:
                    err.info(
                        "With --project + --mr, --scm auto assumes GitHub MR refs. "
                        "For GitLab MRs use an MR URL or pass --scm gitlab."
                    )
                if target.mr_iid is not None:
                    err.info(
                        "If the API returns findings on a source branch but not on refs/merge-requests/…, "
                        "pass --source-branch <name> (or rely on scan metadata when a recent CI scan matches)."
                    )
                err.info(
                    "Try widening time: drop --no-all-time / --since-years for full history, or increase "
                    "--since-years; optional --dedup to match UI."
                )
            if agg.by_product:
                err.subhead("By product")
                for prod, c in agg.by_product.most_common():
                    err.count_line(prod, c)
            if agg.by_ref:
                err.subhead("By ref")
                for ref, c in agg.by_ref.most_common():
                    err.count_line(ref, c)
            if agg.by_severity:
                err.subhead("By severity")
                for sev, c in agg.by_severity.most_common():
                    err.count_line(sev, c)
            if agg.top_rules:
                err.subhead("Top rules")
                for name, c in agg.top_rules:
                    err.count_line(name, c)
            if discover_repo_refs:
                repo_wide_urls: list[str] = []
                for it in issue_types:
                    repo_wide_urls.append(
                        SemgrepClient.findings_api_url(
                            dep.slug,
                            repos=None,
                            ref=None,
                            since_epoch=since,
                            page=0,
                            page_size=3000,
                            dedup=dedup,
                            issue_type=it,
                            repository_ids=repository_ids,
                        )
                    )
                repo_wide_url = repo_wide_urls[0] if repo_wide_urls else None
                err.subhead("Repo-wide discovery (Findings API)")
                for i, ru in enumerate(repo_wide_urls):
                    label = issue_types[i] if i < len(issue_types) else str(i)
                    err.kv(f"Findings API ({label})", ru)
                if not repo_wide_urls and include_secrets and secrets_api_print:
                    err.kv("Secrets API (ref-filtered)", secrets_api_print)
                elif include_secrets and secrets_api_print:
                    err.kv("Secrets API (same window)", secrets_api_print)
                if disc_trunc:
                    dw = (
                        f"Discovery or secrets pagination capped (--discover-max-findings "
                        f"{args.discover_max_findings} or secrets page limit); results may be incomplete."
                    )
                    warnings.append(dw)
                    err.warn(dw)
            if args.aggregate_json_out:
                since_dt_iso = (
                    None if since is None else datetime.fromtimestamp(since, tz=timezone.utc).isoformat()
                )
                payload = {
                    "deployment_slug": dep.slug,
                    "deployment_id": dep.id,
                    "project": target.project,
                    "mr_iid": target.mr_iid,
                    "branch": target.branch,
                    "scm": scm.value,
                    "source_branch": sb_raw,
                    "source_branch_ref": source_branch_ref,
                    "branch_only_ref": branch_only_ref,
                    "products": args.products,
                    "issue_types": list(issue_types),
                    "include_secrets": include_secrets,
                    "since_epoch": since,
                    "since_utc": since_dt_iso,
                    "all_time": since is None,
                    "aggregate": aggregate_result_to_jsonable(agg),
                    "discover_repo_refs": discover_repo_refs,
                    "discover_max_findings": args.discover_max_findings,
                    "discover_truncated": disc_trunc,
                }
                write_aggregate_json(args.aggregate_json_out, payload)

        if args.output_json or html_out:
            ui_org = f"https://semgrep.dev/orgs/{args.org_slug}/findings" if args.org_slug else None
            report = build_run_report(
                generated_at=datetime.now(timezone.utc),
                input_url=args.url,
                target={
                    "project": target.project,
                    "mr_iid": target.mr_iid,
                    "branch": target.branch,
                    "source_branch": sb_raw,
                    "source_branch_ref": source_branch_ref,
                    "branch_only_ref": branch_only_ref,
                    "products": args.products,
                },
                scm=scm.value,
                ref_candidates=list(candidates),
                since_epoch=since,
                until_epoch=until_epoch_filter,
                since_years_requested=since_years_requested_for_report,
                since_years_applied=since_years_applied_report
                if since_years_applied_report is not None
                else since_years_effective,
                findings_lookback_minimum_years=0.0,
                all_time=since is None,
                warnings=warnings,
                org_slug=args.org_slug,
                matched_ref=chosen_ref or "",
                findings_ui_default="https://semgrep.dev/orgs/-/findings",
                findings_ui_org=ui_org,
                findings_api_url=api_url,
                findings_api_by_issue_type=findings_api_by_issue_type,
                secrets_api_url=secrets_api_print,
                deployment_slug=dep.slug,
                deployment_id=dep.id,
                project_name=target.project,
                project_id=proj.id,
                scan_matched_url=scan_matched_url,
                scan_matched_fields=scan_matched_fields,
                scan_status=scan_status,
                scan_error=scan_error,
                aggregate=agg,
                aggregate_rows=agg_rows if agg is not None else None,
                discover_repo_refs=discover_repo_refs,
                discover_truncated=disc_trunc,
                discover_max_findings=args.discover_max_findings,
                repo_wide_findings_api_url=repo_wide_url,
                findings_preview_limit=args.report_findings_limit,
            )
            if args.output_json:
                write_report_json(args.output_json, report)
                out.ok(f"Wrote JSON report  {args.output_json}")
            if html_out:
                write_report_html(html_out, report)
                out.ok(f"Wrote HTML report  {html_out}")


if __name__ == "__main__":
    main()
