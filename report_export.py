"""
Write a human-readable JSON + HTML report for a CLI run.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from aggregate_mr_findings import AggregateResult, aggregate_result_to_jsonable, finding_summary


def flatten_scan_detail_for_report(detail: dict[str, Any] | None) -> list[dict[str, str]]:
    """Turn ``get_scan`` JSON into simple rows for HTML/JSON tables."""
    if not detail:
        return []
    out: list[dict[str, str]] = []

    def add(label: str, val: Any) -> None:
        if val is None or val == "":
            return
        if isinstance(val, (dict, list)):
            try:
                s = json.dumps(val, ensure_ascii=False)
            except (TypeError, ValueError):
                s = str(val)
            val = s[:800] + ("…" if len(s) > 800 else "")
        else:
            val = str(val)
        out.append({"field": label, "value": val})

    add("Scan ID", detail.get("id"))
    meta = detail.get("meta") or detail.get("Meta") or {}
    if isinstance(meta, dict):
        add("MR / pull request ID", meta.get("pull_request_id") or meta.get("pullRequestId"))
        add("Branch (scan meta)", meta.get("branch") or meta.get("Branch"))
        add("Base ref", meta.get("base_ref") or meta.get("baseRef"))
        add("Commit SHA", meta.get("commit") or meta.get("commit_sha") or meta.get("commitSha"))
    add("Branch", detail.get("branch"))
    add("Commit", detail.get("commit"))
    add("Status", detail.get("status"))
    add("Started at", detail.get("started_at") or detail.get("startedAt"))
    add("Completed at", detail.get("completed_at") or detail.get("completedAt"))
    ec = detail.get("exit_code")
    if ec is None:
        ec = detail.get("exitCode")
    add("Exit code", ec)
    fc = detail.get("findings_counts") or detail.get("findingsCounts")
    if isinstance(fc, dict):
        add("Findings (total)", fc.get("total"))
        add("Code (SAST)", fc.get("code"))
        add("Supply chain", fc.get("supply_chain") or fc.get("supplyChain"))
        add("Secrets", fc.get("secrets"))
    add("Repository ID", detail.get("repository_id") or detail.get("repositoryId"))
    return out


def findings_preview_list(
    rows: list[dict[str, Any]],
    limit: int,
    *,
    org_slug: str | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    if limit <= 0:
        return [], bool(rows)
    truncated = len(rows) > limit
    org_path = (org_slug or "").strip() or "-"
    return [finding_summary(f, org_path=org_path) for f in rows[:limit]], truncated


def build_run_report(
    *,
    generated_at: datetime,
    input_url: str | None,
    target: dict[str, Any],
    scm: str,
    ref_candidates: list[str],
    since_epoch: float | None,
    until_epoch: float | None = None,
    since_years_requested: float | None = None,
    since_years_applied: float | None = None,
    findings_lookback_minimum_years: float = 3.0,
    all_time: bool = False,
    warnings: list[str],
    org_slug: str | None,
    matched_ref: str,
    findings_ui_default: str,
    findings_ui_org: str | None,
    findings_api_url: str,
    findings_api_by_issue_type: dict[str, str] | None = None,
    secrets_api_url: str | None = None,
    deployment_slug: str,
    deployment_id: int,
    project_name: str,
    project_id: int,
    scan_matched_url: str | None,
    scan_matched_fields: list[dict[str, str]] | None = None,
    scan_status: str,
    scan_error: str | None,
    aggregate: AggregateResult | None,
    aggregate_rows: list[dict[str, Any]] | None,
    discover_repo_refs: bool,
    discover_truncated: bool,
    discover_max_findings: int,
    repo_wide_findings_api_url: str | None,
    findings_preview_limit: int,
) -> dict[str, Any]:
    preview: list[dict[str, Any]] = []
    preview_truncated = False
    if aggregate_rows:
        preview, preview_truncated = findings_preview_list(
            aggregate_rows, findings_preview_limit, org_slug=org_slug
        )

    agg_block: dict[str, Any] | None = None
    if aggregate is not None:
        agg_block = {
            **aggregate_result_to_jsonable(aggregate),
            "discover_repo_refs": discover_repo_refs,
            "discover_truncated": discover_truncated,
            "discover_max_findings": discover_max_findings,
        }

    applied_years = since_years_applied if since_years_applied is not None else since_years_requested
    since_block: dict[str, Any] = {
        "all_time": all_time or since_epoch is None,
        "years_lookback": None if since_epoch is None else applied_years,
        "years_lookback_requested": since_years_requested,
        "years_lookback_applied": None if since_epoch is None else applied_years,
        "years_lookback_minimum": findings_lookback_minimum_years,
        "epoch_seconds": since_epoch,
        "utc": (
            datetime.fromtimestamp(since_epoch, tz=timezone.utc).isoformat()
            if since_epoch is not None
            else None
        ),
        "until_epoch_seconds": until_epoch,
        "until_utc": (
            datetime.fromtimestamp(until_epoch, tz=timezone.utc).isoformat()
            if until_epoch is not None
            else None
        ),
    }

    links: dict[str, Any] = {
        "findings_ui_default": findings_ui_default,
        "findings_ui_org": findings_ui_org,
        "findings_api": findings_api_url,
        "findings_api_by_issue_type": findings_api_by_issue_type or {},
        "secrets_api": secrets_api_url,
        "repo_wide_findings_api": repo_wide_findings_api_url,
    }

    return {
        "report_version": 1,
        "generated_at": generated_at.isoformat(),
        "input_url": input_url,
        "target": target,
        "scm": scm,
        "ref_candidates": list(ref_candidates),
        "since": since_block,
        "warnings": list(warnings),
        "links": links,
        "resolution": {
            "matched_ref": matched_ref,
            "deployment": {"slug": deployment_slug, "id": deployment_id},
            "project": {"name": project_name, "id": project_id},
        },
        "scan_lookup": {
            "status": scan_status,
            "matched_scan_api_url": scan_matched_url,
            "matched_fields": list(scan_matched_fields or []),
            "error": scan_error,
        },
        "aggregate": agg_block,
        "findings_preview": {
            "limit": findings_preview_limit,
            "returned": len(preview),
            "truncated": preview_truncated,
            "findings": preview,
        },
    }


def write_report_json(path: str | Path, report: dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)


def write_report_html(path: str | Path, report: dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_render_html(report), encoding="utf-8")


def _e(s: Any) -> str:
    if s is None:
        return ""
    return escape(str(s), quote=False)


def _link_cell(url: Any, *, label: str = "Open") -> str:
    if not url:
        return '<span class="empty">—</span>'
    u = escape(str(url), quote=True)
    return f'<a class="link-action" href="{u}" target="_blank" rel="noopener noreferrer">{_e(label)}</a>'


def _severity_badge(severity: Any) -> str:
    raw = str(severity or "unknown").strip().lower()
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in raw)[:48] or "unknown"
    return f'<span class="badge sev-{escape(safe, quote=False)}">{_e(severity or "unknown")}</span>'


def _link_row(label: str, url: str | None) -> str:
    if not url:
        return f'<tr><th scope="row">{_e(label)}</th><td><span class="empty">—</span></td></tr>'
    uq = escape(url, quote=True)
    return (
        f'<tr><th scope="row">{_e(label)}</th><td>'
        f'<a href="{uq}" target="_blank" rel="noopener noreferrer">{_e(url)}</a></td></tr>'
    )


def _scan_explanation(status: str, mr_iid: Any) -> str:
    if status == "skipped":
        if mr_iid is None:
            return (
                "No merge-request number in this run (for example, branch-only mode), so the 30-day scan search "
                "does not apply. <strong>Findings</strong> aggregation still uses the configured time window."
            )
        return (
            "Not run; MR CI scan lookup was disabled with <code>--no-scan-search</code>. "
            "That lookup searches about the last <strong>30 days</strong> of scan jobs — separate from long-lived "
            "<strong>findings</strong> in the tables above."
        )
    if status == "matched":
        return "A recent scan in Semgrep’s logs matched this MR number. The link is raw scan JSON from the API."
    if status == "no_match":
        return (
            "No scan in the short window matched this MR. Your findings can still exist; they are stored independently of this scan search."
        )
    if status == "error":
        return "The scan search API returned an error (see below). Findings aggregation is unaffected."
    return ""


def _render_html(report: dict[str, Any]) -> str:
    links = report.get("links") or {}
    resolution = report.get("resolution") or {}
    deploy = resolution.get("deployment") or {}
    proj = resolution.get("project") or {}
    scan = report.get("scan_lookup") or {}
    agg = report.get("aggregate")
    preview = report.get("findings_preview") or {}
    findings = preview.get("findings") or []
    warnings = report.get("warnings") or []
    target = report.get("target") or {}
    since = report.get("since") or {}

    by_type = links.get("findings_api_by_issue_type") or {}
    api_rows = "".join(
        _link_row(f"Findings API sample · {k.upper()}", v)
        for k, v in sorted(by_type.items(), key=lambda x: x[0])
    )
    if not api_rows and links.get("findings_api"):
        api_rows = _link_row("Findings API sample", links.get("findings_api"))
    rows_link = "".join(
        [
            _link_row("Code findings (Semgrep UI, default org)", links.get("findings_ui_default")),
            _link_row("Code findings (your org slug, if set)", links.get("findings_ui_org")),
            api_rows,
            _link_row("Secrets API (JSON sample query)", links.get("secrets_api")),
            _link_row("Findings API — repo-wide discovery sample", links.get("repo_wide_findings_api")),
        ]
    )

    warn_block = ""
    if warnings:
        items = "".join(f"<li>{_e(w)}</li>" for w in warnings)
        warn_block = (
            '<aside class="callout callout--note" role="note">'
            "<h3 class=\"callout-title\">Notes for this run</h3>"
            "<p class=\"callout-lead\">Context only — not necessarily errors.</p>"
            f"<ul class=\"callout-list\">{items}</ul></aside>"
        )

    total_findings: int | None = None
    if agg is not None:
        try:
            total_findings = int(agg.get("total_unique_findings") or 0)
        except (TypeError, ValueError):
            total_findings = None

    results_lead = ""
    if agg is not None and total_findings is not None:
        if total_findings == 0:
            results_lead = (
                '<div class="alert alert--warn" role="status">'
                "<p><strong>No findings</strong> matched this MR/branch for the selected products and time window.</p>"
                "<p class=\"alert-detail\">If the Semgrep app still shows issues, try <code>--source-branch</code> "
                "(GitLab) or confirm <code>--org-slug</code> for correct links. "
                "Runs default to full history; use <code>--verbose</code> or <code>--dedup</code> if counts still disagree.</p>"
                "</div>"
            )
        else:
            results_lead = (
                f'<div class="alert alert--ok" role="status">'
                f"<p><strong>{_e(total_findings)}</strong> unique finding(s) in this report "
                "(one row per product where applicable).</p></div>"
            )

    agg_block = ""
    if agg:
        by_ref = agg.get("by_ref") or {}
        by_sev = agg.get("by_severity") or {}
        by_prod = agg.get("by_product") or {}
        by_ref_rows = "".join(f"<tr><td>{_e(k)}</td><td class=\"num\">{_e(v)}</td></tr>" for k, v in by_ref.items())
        by_sev_rows = "".join(f"<tr><td>{_e(k)}</td><td class=\"num\">{_e(v)}</td></tr>" for k, v in by_sev.items())
        by_prod_rows = "".join(f"<tr><td>{_e(k)}</td><td class=\"num\">{_e(v)}</td></tr>" for k, v in by_prod.items())
        rules = agg.get("top_rules") or []
        rule_rows = "".join(
            f"<tr><td class=\"cell-rule\">{_e(r.get('rule'))}</td><td class=\"num\">{_e(r.get('count'))}</td></tr>"
            for r in rules
        )
        nuniq = _e(agg.get("total_unique_findings"))
        trunc_note = ""
        if agg.get("discover_truncated"):
            trunc_note = (
                '<p class="fine-print">Row cap reached (<code>--discover-max-findings</code>); totals may be incomplete.</p>'
            )
        empty_row = '<tr><td colspan="2" class="empty">No data</td></tr>'
        agg_block = (
            '<section class="card" id="results" aria-labelledby="results-heading">'
            '<div class="card-head">'
            '<h2 id="results-heading">Results summary</h2>'
            "<p class=\"card-desc\">From Semgrep <strong>Findings</strong> and <strong>Secrets</strong> APIs for your "
            "time window. This is separate from the short <strong>CI scan</strong> history section below.</p>"
            "</div>"
            f"{results_lead}{trunc_note}"
            f'<p class="metric\"><span class="metric-label">Unique findings</span> <span class="metric-value">{nuniq}</span></p>'
            '<div class="stats-grid">'
            '<div class="stat-block"><h3>By product</h3><table class="data-table">'
            '<thead><tr><th scope="col">Product</th><th scope="col" class="num">Count</th></tr></thead><tbody>'
            f"{by_prod_rows or empty_row}</tbody></table></div>"
            '<div class="stat-block"><h3>By severity</h3><table class="data-table">'
            '<thead><tr><th scope="col">Severity</th><th scope="col" class="num">Count</th></tr></thead><tbody>'
            f"{by_sev_rows or empty_row}</tbody></table></div>"
            '<div class="stat-block stat-block--wide"><h3>By Git ref</h3><table class="data-table">'
            '<thead><tr><th scope="col">Ref</th><th scope="col" class="num">Count</th></tr></thead><tbody>'
            f"{by_ref_rows or empty_row}</tbody></table></div>"
            '<div class="stat-block stat-block--wide"><h3>Top rules</h3><table class="data-table">'
            '<thead><tr><th scope="col">Rule</th><th scope="col" class="num">Count</th></tr></thead><tbody>'
            f"{rule_rows or empty_row}</tbody></table></div>"
            "</div></section>"
        )

    prev_block = ""
    if findings:
        fr = "".join(
            "<tr>"
            f"<td class=\"cell-mono col-tight\">{_e(f.get('id'))}</td>"
            f"<td class=\"col-tight\">{_e(f.get('product'))}</td>"
            f"<td class=\"col-tight\">{_severity_badge(f.get('severity'))}</td>"
            f"<td class=\"col-rule\">{_e(f.get('rule'))}</td>"
            f"<td class=\"cell-mono cell-clip col-ref\" title=\"{escape(str(f.get('ref') or ''), quote=True)}\">"
            f"{_e(f.get('ref'))}</td>"
            f"<td class=\"cell-loc col-tight\"><span class=\"cell-path\">{_e(f.get('path'))}</span>"
            f'<span class="cell-line">:{_e(f.get("line"))}</span></td>'
            f"<td class=\"col-tight\">{_link_cell(f.get('finding_url'), label='Open')}</td>"
            f"<td class=\"col-tight\">{_link_cell(f.get('line_of_code_url'), label='Source')}</td>"
            f"<td class=\"cell-time col-time\">{_e(f.get('created_at'))}</td>"
            f"<td class=\"cell-time col-time\">{_e(f.get('updated_at'))}</td>"
            "</tr>"
            for f in findings
        )
        note = ""
        if preview.get("truncated"):
            note = (
                f'<p class="fine-print">Showing the first {_e(preview.get("returned"))} rows. '
                "Increase <code>--report-findings-limit</code> to list more.</p>"
            )
        prev_block = (
            '<section class="card" id="findings-detail" aria-labelledby="findings-heading">'
            '<div class="card-head">'
            '<h2 id="findings-heading">Finding details</h2>'
            "<p class=\"card-desc\">Direct links open in a new tab.</p>"
            "</div>"
            f"{note}"
            '<div class="table-scroll" role="region" aria-label="Finding details table" tabindex="0">'
            '<table class="data-table data-table--dense findings-table">'
            "<thead><tr>"
            '<th scope="col" class="col-tight">ID</th>'
            '<th scope="col" class="col-tight">Product</th>'
            '<th scope="col" class="col-tight">Severity</th>'
            '<th scope="col" class="col-rule">Rule</th>'
            '<th scope="col" class="col-ref">Ref</th>'
            '<th scope="col" class="col-tight">Location</th>'
            '<th scope="col" class="col-tight">In Semgrep</th>'
            '<th scope="col" class="col-tight">In repo</th>'
            '<th scope="col" class="col-time">First seen</th>'
            '<th scope="col" class="col-time">Updated</th>'
            f"</tr></thead><tbody>{fr}</tbody></table></div></section>"
        )
    elif agg is not None:
        prev_block = (
            '<section class="card" id="findings-detail">'
            "<h2>Finding details</h2>"
            "<p class=\"fine-print\">No rows to show — count is zero or "
            "<code>--report-findings-limit</code> is 0.</p></section>"
        )

    matched_fields = scan.get("matched_fields") or []
    scan_url = scan.get("matched_scan_api_url")
    scan_id_line = ""
    if scan_url:
        uq = escape(str(scan_url), quote=True)
        sid = None
        for r in matched_fields if isinstance(matched_fields, list) else []:
            if isinstance(r, dict) and str(r.get("field")) == "Scan ID":
                sid = r.get("value")
                break
        if sid is not None:
            scan_id_line = (
                f'<p class="scan-api-line"><span class="label">Scan ID</span> {_e(sid)} · '
                f'<a class="link-action" href="{uq}" target="_blank" rel="noopener noreferrer">View API JSON</a></p>'
            )
        else:
            scan_id_line = (
                f'<p class="scan-api-line"><a class="link-action" href="{uq}" target="_blank" '
                f'rel="noopener noreferrer">View scan API JSON</a></p>'
            )
    scan_table_html = ""
    if isinstance(matched_fields, list) and matched_fields:
        trs = "".join(
            f"<tr><th scope=\"row\">{_e(r.get('field'))}</th><td>{_e(r.get('value'))}</td></tr>"
            for r in matched_fields
            if isinstance(r, dict)
        )
        if trs:
            scan_table_html = (
                '<h3 class="subsection-title">Matched scan metadata</h3>'
                '<div class="table-scroll"><table class="data-table scan-match">'
                "<thead><tr><th scope=\"col\">Field</th><th scope=\"col\">Value</th></tr></thead><tbody>"
                f"{trs}</tbody></table></div>"
            )

    scan_err_html = ""
    if scan.get("error"):
        scan_err_html = f'<p class="callout callout--error">{_e(scan.get("error"))}</p>'

    until_u = _e(since["until_utc"]) if since.get("until_utc") is not None else "—"
    since_utc_disp = _e(since["utc"]) if since.get("utc") is not None else "—"
    if since.get("all_time"):
        since_cell = (
            "All time (no <code>since</code> on Findings/Secrets APIs)."
            f'<br/><span class="muted">Upper bound (client filter, if set): {until_u}</span>'
        )
    else:
        app = since.get("years_lookback_applied")
        req = since.get("years_lookback_requested")
        lines = [
            f"<strong>Since</strong> (UTC): {since_utc_disp}",
            f"<strong>Until</strong> (UTC): {until_u}",
        ]
        if app is not None:
            try:
                app_r = _e(round(float(app), 3))
                if req is not None:
                    lines.append(
                        f'<span class="muted">Window ≈ {app_r} years '
                        f"(<code>--since-years</code> {_e(req)})</span>"
                    )
                elif since.get("utc"):
                    lines.append(
                        f'<span class="muted">Window ≈ {app_r} years '
                        "(calendar <code>--since-date</code> / <code>--until-date</code>)</span>"
                    )
                else:
                    lines.append(f'<span class="muted">Window ≈ {app_r} years</span>')
            except (TypeError, ValueError):
                pass
        since_cell = "<br/>".join(lines)

    title = f"{_e(target.get('project', 'project'))} · Semgrep report"

    mr_or_branch = ""
    if target.get("mr_iid") is not None:
        mr_or_branch = f"Merge request #{_e(target.get('mr_iid'))}"
    elif target.get("branch"):
        mr_or_branch = f"Branch: {_e(target.get('branch'))}"
    else:
        mr_or_branch = "—"

    hero_stat = ""
    if total_findings is not None:
        hero_stat = (
            f'<div class="hero-stat" role="presentation"><span class="hero-stat-value">{_e(total_findings)}</span>'
            '<span class="hero-stat-label">unique findings</span></div>'
        )
    elif agg is None:
        hero_stat = '<div class="hero-stat hero-stat--muted"><span class="hero-stat-label">Aggregation off</span></div>'

    hero_block = (
        '<header class="report-hero">'
        '<p class="report-kicker">Semgrep AppSec Platform</p>'
        f'<h1 class="report-title">{_e(target.get("project", "Project"))}</h1>'
        f'<p class="report-subtitle">{mr_or_branch} · Products: {_e(target.get("products"))}</p>'
        f'<div class="hero-row">{hero_stat}'
        f'<time class="report-time" datetime="{_e(report.get("generated_at"))}">'
        f'{_e(report.get("generated_at"))}</time></div></header>'
    )

    no_aggregate_section = ""
    if agg is None:
        no_aggregate_section = (
            '<section class="card card--muted">'
            "<h2>No aggregate block</h2>"
            "<p class=\"fine-print\">Finding aggregation was disabled (e.g. <code>--no-aggregate-findings</code>). "
            "Only target, resolution, and reference links apply.</p></section>"
        )

    scan_status = str(scan.get("status") or "")
    if scan_status == "skipped":
        if target.get("mr_iid") is None:
            scan_status_plain = "Not applicable (no MR number)"
        else:
            scan_status_plain = "Disabled (--no-scan-search)"
    else:
        scan_status_plain = {
            "matched": "Matched a recent scan (~30 days)",
            "no_match": "No matching recent scan (~30 days)",
            "error": "Scan search failed",
        }.get(scan_status, scan_status or "—")

    links_intro = (
        '<section class="card card--secondary" id="reference-links">'
        "<h2>Reference links</h2>"
        "<p class=\"fine-print\">Open Semgrep in the browser or sample API URLs (filters may return empty JSON even when "
        "this report has rows). Your <strong>results</strong> are in the summary and table above.</p>"
        f'<table class="data-table data-table--kv">{rows_link}</table>'
        "</section>"
    )

    scan_section = (
        '<section class="card card--secondary" id="ci-scan" aria-labelledby="scan-heading">'
        '<h2 id="scan-heading">CI scan history (~30 days)</h2>'
        f"<p class=\"card-desc\">{_scan_explanation(scan_status, target.get('mr_iid'))}</p>"
        f'<p class="status-line"><span class="label">Status</span> {_e(scan_status_plain)}</p>'
        f"{scan_id_line}"
        f"{scan_table_html}"
        f"{scan_err_html}"
        "</section>"
    )

    long_term_explainer = ""
    if agg is not None:
        long_term_explainer = (
            '<details class="accordion">'
            "<summary>How this report collects findings</summary>"
            "<div class=\"accordion-body\">"
            "<ul>"
            "<li>Semgrep stores <strong>findings</strong> (SAST, SCA, secrets) per repository and Git <strong>ref</strong>.</li>"
            "<li>This tool queries the <strong>Findings</strong> and <strong>Secrets</strong> APIs with your "
            "<strong>time window</strong> (default: full history, no <code>since</code> on the APIs; use "
            "<code>--no-all-time</code>, <code>--since-years</code>, <code>--since-date</code>, or "
            "<code>--until-date</code> to narrow).</li>"
            "<li>It matches MR/source-branch refs, and unless <code>--no-repo-discover</code> is set, also scans "
            "<strong>repo-wide</strong> rows and filters client-side.</li>"
            "<li>The <strong>CI scan</strong> section is separate: it only searches recent scan jobs Semgrep logged, "
            "not the long-lived findings database.</li>"
            "</ul></div></details>"
        )

    run_context_section = (
        '<section class="card" id="context">'
        "<h2>Run context</h2>"
        '<div class="context-grid">'
        "<div>"
        "<h3 class=\"subsection-title\">Target</h3>"
        '<table class="data-table data-table--kv">'
        f"<tr><th scope=\"row\">Project</th><td>{_e(target.get('project'))}</td></tr>"
        f"<tr><th scope=\"row\">MR / PR</th><td>{_e(target.get('mr_iid'))}</td></tr>"
        f"<tr><th scope=\"row\">Branch</th><td>{_e(target.get('branch'))}</td></tr>"
        f"<tr><th scope=\"row\">Source branch (CLI)</th><td>{_e(target.get('source_branch'))}</td></tr>"
        f"<tr><th scope=\"row\">Resolved source ref</th><td class=\"cell-mono cell-clip\">{_e(target.get('source_branch_ref'))}</td></tr>"
        f"<tr><th scope=\"row\">Branch-only ref</th><td class=\"cell-mono cell-clip\">{_e(target.get('branch_only_ref'))}</td></tr>"
        f"<tr><th scope=\"row\">Products</th><td>{_e(target.get('products'))}</td></tr>"
        f"<tr><th scope=\"row\">Input URL</th><td class=\"cell-clip\">{_e(report.get('input_url'))}</td></tr>"
        f"<tr><th scope=\"row\">SCM</th><td>{_e(report.get('scm'))}</td></tr>"
        f"<tr><th scope=\"row\">Ref candidates</th><td class=\"cell-mono cell-clip\">{_e(', '.join(report.get('ref_candidates') or []))}</td></tr>"
        f"<tr><th scope=\"row\">Time window</th><td>{since_cell}</td></tr>"
        "</table></div>"
        "<div>"
        "<h3 class=\"subsection-title\">Resolution</h3>"
        '<table class="data-table data-table--kv">'
        f"<tr><th scope=\"row\">Sample ref (example URLs)</th><td class=\"cell-mono cell-clip\">{_e(resolution.get('matched_ref'))}</td></tr>"
        f"<tr><th scope=\"row\">Deployment</th><td>{_e(deploy.get('slug'))} <span class=\"fine-print\">(id {_e(deploy.get('id'))})</span></td></tr>"
        f"<tr><th scope=\"row\">Project (API)</th><td>{_e(proj.get('name'))} <span class=\"fine-print\">(id {_e(proj.get('id'))})</span></td></tr>"
        "</table>"
        "<p class=\"fine-print\">The sample ref is used only to build illustrative API links in Reference links — "
        "not to limit aggregation when repo-wide discovery is on.</p>"
        "</div></div></section>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta name="color-scheme" content="light"/>
  <title>{title}</title>
  <style>
    :root {{
      --bg: #f4f5f7;
      --surface: #ffffff;
      --text: #0f172a;
      --text-muted: #64748b;
      --border: #e2e8f0;
      --accent: #13bf9d;
      --accent-dim: #0d9488;
      --warn-bg: #fffbeb;
      --warn-border: #f59e0b;
      --ok-bg: #ecfdf5;
      --ok-border: #10b981;
      --error-bg: #fef2f2;
      --radius: 10px;
      --shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
      --font: "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", sans-serif;
      --mono: ui-monospace, "Cascadia Code", "Source Code Pro", Menlo, monospace;
    }}
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: var(--font);
      font-size: 15px;
      line-height: 1.5;
      color: var(--text);
      background: var(--bg);
    }}
    main {{
      max-width: 68rem;
      margin: 0 auto;
      padding: 1.5rem 1.25rem 3rem;
    }}
    .report-hero {{
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 55%, #134e4a 100%);
      color: #f8fafc;
      padding: 2rem 1.5rem 1.75rem;
      margin: -1.5rem -1.25rem 2rem;
      border-radius: 0 0 var(--radius) var(--radius);
      box-shadow: var(--shadow);
    }}
    .report-kicker {{
      margin: 0 0 0.35rem;
      font-size: 0.7rem;
      font-weight: 600;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: #94a3b8;
    }}
    .report-title {{
      margin: 0;
      font-size: clamp(1.5rem, 4vw, 1.85rem);
      font-weight: 700;
      letter-spacing: -0.02em;
      line-height: 1.2;
    }}
    .report-subtitle {{
      margin: 0.5rem 0 0;
      font-size: 0.95rem;
      color: #cbd5e1;
    }}
    .hero-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 1rem 1.5rem;
      margin-top: 1.25rem;
      padding-top: 1rem;
      border-top: 1px solid rgba(148, 163, 184, 0.25);
    }}
    .hero-stat {{
      display: flex;
      flex-direction: column;
      gap: 0.15rem;
    }}
    .hero-stat-value {{
      font-size: 1.75rem;
      font-weight: 700;
      color: #5eead4;
      line-height: 1;
    }}
    .hero-stat-label {{
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: #94a3b8;
    }}
    .hero-stat--muted .hero-stat-label {{ font-size: 0.85rem; text-transform: none; letter-spacing: 0; }}
    .report-time {{
      margin-left: auto;
      font-size: 0.8rem;
      color: #94a3b8;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1.25rem 1.35rem;
      margin-bottom: 1.25rem;
      box-shadow: var(--shadow);
    }}
    .card--secondary {{ background: #fafbfc; box-shadow: none; }}
    .card--muted {{ border-style: dashed; opacity: 0.95; }}
    .card-head {{ margin-bottom: 1rem; }}
    .card h2 {{
      margin: 0 0 0.35rem;
      font-size: 1.15rem;
      font-weight: 650;
      letter-spacing: -0.01em;
    }}
    .card-desc {{
      margin: 0;
      font-size: 0.875rem;
      color: var(--text-muted);
      max-width: 52rem;
    }}
    .subsection-title {{
      margin: 0 0 0.5rem;
      font-size: 0.8rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
    }}
    .metric {{
      display: flex;
      align-items: baseline;
      gap: 0.5rem;
      margin: 1rem 0;
      padding: 0.65rem 0.85rem;
      background: #f8fafc;
      border-radius: 8px;
      border: 1px solid var(--border);
    }}
    .metric-label {{ font-size: 0.8rem; color: var(--text-muted); }}
    .metric-value {{ font-size: 1.25rem; font-weight: 700; }}
    .stats-grid {{
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 1rem;
      margin-top: 0.5rem;
    }}
    @media (max-width: 52rem) {{
      .stats-grid {{ grid-template-columns: 1fr; }}
    }}
    .stat-block--wide {{ grid-column: 1 / -1; }}
    .stat-block h3 {{ margin-top: 0; }}
    .stat-block .data-table {{
      table-layout: fixed;
      width: 100%;
    }}
    .stat-block .data-table th:first-child,
    .stat-block .data-table td:first-child {{
      width: 72%;
      word-break: break-word;
      overflow-wrap: anywhere;
    }}
    .data-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.8125rem;
    }}
    .data-table th, .data-table td {{
      border: 1px solid var(--border);
      padding: 0.45rem 0.55rem;
      text-align: left;
      vertical-align: top;
    }}
    .data-table thead th {{
      background: #f1f5f9;
      font-weight: 600;
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #475569;
    }}
    .data-table--kv {{
      table-layout: fixed;
      width: 100%;
    }}
    .data-table--kv th[scope="row"] {{
      width: 11rem;
      background: #f8fafc;
      font-weight: 500;
      color: #475569;
      white-space: normal;
      word-break: break-word;
      overflow-wrap: anywhere;
      vertical-align: top;
    }}
    .data-table--kv td {{
      min-width: 0;
      word-break: break-word;
      overflow-wrap: anywhere;
      vertical-align: top;
    }}
    .data-table--kv td.cell-mono {{
      word-break: break-all;
    }}
    /* Override global .cell-clip: nowrap lets KV tables grow past the card */
    .data-table--kv .cell-clip {{
      max-width: none;
      white-space: normal;
      overflow: visible;
      text-overflow: clip;
    }}
    .data-table--dense th, .data-table--dense td {{ padding: 0.35rem 0.45rem; }}
    .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .cell-mono {{ font-family: var(--mono); font-size: 0.78rem; }}
    .cell-clip {{
      max-width: min(36rem, 100%);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    /* Summary “Top rules” only — do not cap the main findings table rule column */
    .stat-block .cell-rule {{
      max-width: 28rem;
      word-break: break-word;
      overflow-wrap: anywhere;
    }}
    .cell-loc {{ white-space: nowrap; }}
    .cell-path {{ font-family: var(--mono); font-size: 0.78rem; }}
    .cell-line {{ color: var(--text-muted); }}
    .cell-time {{ font-size: 0.72rem; color: var(--text-muted); }}
    .table-scroll {{ overflow-x: auto; margin: 0 -0.25rem; padding: 0 0.25rem; -webkit-overflow-scrolling: touch; }}
    .findings-table {{
      min-width: 72rem;
      table-layout: auto;
    }}
    .findings-table thead th {{ position: sticky; top: 0; z-index: 1; }}
    .findings-table .col-tight {{
      width: 0.1%;
      white-space: nowrap;
      vertical-align: top;
    }}
    .findings-table .col-ref {{
      max-width: 11rem;
      width: 11rem;
    }}
    .findings-table .col-ref.cell-clip {{ max-width: 11rem; }}
    .findings-table th.col-rule,
    .findings-table td.col-rule {{
      min-width: 22rem;
      width: 32%;
      vertical-align: top;
      font-family: var(--mono);
      font-size: 0.78rem;
      line-height: 1.45;
      word-break: break-word;
      overflow-wrap: anywhere;
    }}
    .findings-table th.col-time,
    .findings-table td.col-time {{
      min-width: 19.5rem;
      width: 1%;
      white-space: nowrap;
      vertical-align: top;
      font-variant-numeric: tabular-nums;
    }}
    .empty {{ color: var(--text-muted); font-style: italic; }}
    .fine-print {{ margin: 0.5rem 0 0; font-size: 0.8rem; color: var(--text-muted); max-width: 50rem; }}
    .label {{
      display: inline-block;
      font-size: 0.7rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      margin-right: 0.35rem;
    }}
    .status-line {{ margin: 0.75rem 0; }}
    .scan-api-line {{ margin: 0.5rem 0; }}
    .link-action {{
      display: inline-block;
      font-size: 0.8125rem;
      font-weight: 600;
      color: var(--accent-dim);
      text-decoration: none;
      padding: 0.2rem 0;
    }}
    .link-action:hover {{ text-decoration: underline; }}
    .link-action:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
    /* Long URLs: inline <a> otherwise ignores column width and can paint over the label column */
    .data-table--kv td a {{
      display: inline-block;
      max-width: 100%;
      word-break: break-all;
      overflow-wrap: anywhere;
    }}
    .alert {{
      border-radius: 8px;
      padding: 0.85rem 1rem;
      margin: 0.75rem 0;
      font-size: 0.9rem;
    }}
    .alert p {{ margin: 0.35rem 0 0; }}
    .alert p:first-child {{ margin-top: 0; }}
    .alert-detail {{ font-size: 0.85rem; opacity: 0.95; }}
    .alert--ok {{ background: var(--ok-bg); border: 1px solid var(--ok-border); }}
    .alert--warn {{ background: var(--warn-bg); border: 1px solid var(--warn-border); }}
    .callout {{
      border-radius: var(--radius);
      padding: 1rem 1.15rem;
      margin: 0 0 1.25rem;
      border: 1px solid var(--border);
    }}
    .callout--note {{ background: #fffbeb; border-color: #fcd34d; }}
    .callout-title {{ margin: 0 0 0.35rem; font-size: 0.95rem; }}
    .callout-lead {{ margin: 0 0 0.5rem; font-size: 0.85rem; color: var(--text-muted); }}
    .callout-list {{ margin: 0; padding-left: 1.2rem; font-size: 0.875rem; }}
    .callout-list li {{ margin: 0.35rem 0; }}
    .callout--error {{
      background: var(--error-bg);
      border-color: #fecaca;
      color: #991b1b;
      font-size: 0.875rem;
    }}
    .badge {{
      display: inline-block;
      font-size: 0.6875rem;
      font-weight: 600;
      padding: 0.2em 0.55em;
      border-radius: 999px;
      text-transform: capitalize;
      background: #f1f5f9;
      color: #475569;
    }}
    .sev-critical, .sev-high {{ background: #fee2e2; color: #991b1b; }}
    .sev-medium, .sev-moderate {{ background: #fef3c7; color: #92400e; }}
    .sev-low, .sev-info {{ background: #e0f2fe; color: #0369a1; }}
    .sev-error {{ background: #fee2e2; color: #991b1b; }}
    .sev-warning {{ background: #fef3c7; color: #92400e; }}
    .context-grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 1.5rem;
    }}
    @media (max-width: 52rem) {{ .context-grid {{ grid-template-columns: 1fr; }} }}
    .accordion {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 0 1rem;
      margin-bottom: 1.25rem;
    }}
    .accordion summary {{
      cursor: pointer;
      font-weight: 600;
      padding: 0.9rem 0;
      list-style: none;
    }}
    .accordion summary::-webkit-details-marker {{ display: none; }}
    .accordion-body {{ padding: 0 0 1rem; font-size: 0.875rem; color: var(--text-muted); border-top: 1px solid var(--border); }}
    .accordion-body ul {{ margin: 0.75rem 0 0; padding-left: 1.2rem; }}
    .accordion-body li {{ margin: 0.4rem 0; }}
    code {{
      font-family: var(--mono);
      font-size: 0.84em;
      background: #f1f5f9;
      padding: 0.12em 0.35em;
      border-radius: 4px;
    }}
    table.scan-match th[scope="row"] {{ width: 12rem; white-space: nowrap; }}
    footer.report-footer {{
      text-align: center;
      font-size: 0.75rem;
      color: var(--text-muted);
      padding: 1rem;
      margin-top: 1rem;
    }}
  </style>
</head>
<body>
<main>
  {hero_block}
  {warn_block}
  {no_aggregate_section}
  {agg_block}
  {prev_block}
  {long_term_explainer}
  {run_context_section}
  {scan_section}
  {links_intro}
  <footer class="report-footer">Report format v{_e(report.get("report_version"))} · Semgrep MR findings export</footer>
</main>
</body>
</html>
"""
