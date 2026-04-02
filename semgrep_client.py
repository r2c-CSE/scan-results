"""
HTTP client for Semgrep AppSec Platform API v1.

Auth: ``Authorization: Bearer <token>`` (Team or Enterprise; token from org settings).

See https://semgrep.dev/api/v1/docs/ (OpenAPI: ``/api/v1/public_v1.openapi.yaml``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

import debug_log

BASE_URL = "https://semgrep.dev"


def _http_error_message(exc: httpx.HTTPStatusError) -> str:
    """Status plus response body snippet (Semgrep often returns JSON explaining 400s)."""
    parts = [f"HTTP {exc.response.status_code}"]
    try:
        text = exc.response.text.strip()
        if text:
            parts.append(text[:1500])
    except Exception:
        pass
    return ": ".join(parts) if len(parts) > 1 else parts[0]


@dataclass(frozen=True)
class Deployment:
    id: int
    slug: str
    name: str


@dataclass(frozen=True)
class Project:
    id: int
    name: str


class SemgrepClient:
    def __init__(self, token: str, *, timeout: float = 60.0) -> None:
        self._token = token
        self._timeout = timeout
        self._client = httpx.Client(
            base_url=BASE_URL,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SemgrepClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _get_json(self, path: str, **kwargs: Any) -> Any:
        r = self._client.get(path, **kwargs)
        r.raise_for_status()
        return r.json()

    def _post_json(self, path: str, json: dict[str, Any], **kwargs: Any) -> Any:
        r = self._client.post(path, json=json, **kwargs)
        r.raise_for_status()
        return r.json()

    def list_deployments(self) -> list[Deployment]:
        data = self._get_json("/api/v1/deployments")
        out: list[Deployment] = []
        for d in data.get("deployments") or []:
            out.append(
                Deployment(
                    id=int(d["id"]),
                    slug=str(d["slug"]),
                    name=str(d.get("name") or d["slug"]),
                )
            )
        return out

    def list_projects(self, deployment_slug: str, *, page_size: int = 100) -> list[Project]:
        page = 0
        projects: list[Project] = []
        while True:
            data = self._get_json(
                f"/api/v1/deployments/{deployment_slug}/projects",
                params={"page": page, "page_size": page_size},
            )
            batch = data.get("projects") or []
            for p in batch:
                projects.append(Project(id=int(p["id"]), name=str(p["name"])))
            if len(batch) < page_size:
                break
            page += 1
        return projects

    def list_findings(
        self,
        deployment_slug: str,
        *,
        repos: list[str] | None = None,
        ref: str | None,
        since_epoch: float | None,
        page: int = 0,
        page_size: int = 100,
        dedup: bool = False,
        issue_type: str = "sast",
        repository_ids: list[int] | None = None,
        repo_fallback_names: list[str] | None = None,
    ) -> dict[str, Any]:
        ps = min(max(page_size, 100), 3000)

        def _params(
            *,
            use_repository_ids: bool,
            use_repos: list[str] | None,
        ) -> list[tuple[str, str | int | float]]:
            q: list[tuple[str, str | int | float]] = [
                ("page", page),
                ("page_size", ps),
                ("dedup", str(dedup).lower()),
                ("issue_type", issue_type),
            ]
            if ref is not None:
                q.append(("ref", ref))
            if use_repository_ids and repository_ids:
                for rid in repository_ids:
                    q.append(("repository_ids", int(rid)))
            elif use_repos:
                for repo in use_repos:
                    q.append(("repos", repo))
            if since_epoch is not None:
                q.append(("since", since_epoch))
            return q

        # Prefer repository_ids alone: mixing repos + ids can over-constrain if names differ slightly.
        if repository_ids:
            params = _params(use_repository_ids=True, use_repos=None)
        elif repos:
            params = _params(use_repository_ids=False, use_repos=repos)
        else:
            params = _params(use_repository_ids=False, use_repos=None)

        path = f"/api/v1/deployments/{deployment_slug}/findings"
        if debug_log.enabled():
            debug_log.line(
                f"HTTP GET {path} page={page} page_size={ps} issue_type={issue_type!r} "
                f"ref={ref!r} dedup={dedup} repository_ids={repository_ids!r} since_epoch={since_epoch!r}"
            )
            debug_log.line(f"  query_tuples={params!r}")
        resp = self._get_json(path, params=params)

        from findings_multiproduct import extract_findings_rows

        if (
            page == 0
            and repository_ids
            and repo_fallback_names
            and len(extract_findings_rows(resp, issue_type)) == 0
        ):
            params_fb = _params(use_repository_ids=False, use_repos=repo_fallback_names)
            if debug_log.enabled():
                debug_log.line(
                    "  repository_ids returned 0 parsed rows; retrying ListFindings with repos= only: "
                    f"{params_fb!r}"
                )
            resp = self._get_json(path, params=params_fb)

        if debug_log.enabled():
            debug_log.line(f"  response keys: {debug_log.keys_and_types(resp)}")
            n = len(extract_findings_rows(resp, issue_type))
            debug_log.line(f"  parsed rows (issue_type={issue_type!r}): {n}")
            if n > 0:
                sample = extract_findings_rows(resp, issue_type)[0]
                debug_log.line(f"  first row keys: {debug_log.keys_and_types(sample)}")
                debug_log.line(
                    f"  first row id={sample.get('id')!r} ref={sample.get('ref')!r} "
                    f"relevant_since={sample.get('relevant_since') or sample.get('relevantSince')!r}"
                )
        return resp

    def count_sast_findings(self, findings_response: dict[str, Any]) -> int:
        sast = findings_response.get("sastFindings") or findings_response.get("sast_findings")
        if not sast:
            return 0
        findings = sast.get("findings") or []
        return len(findings)

    def search_scans(
        self,
        deployment_id: int,
        *,
        repository_id: int,
        since_iso: str,
        branch: str | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """
        POST ``/deployments/{id}/scans/search``.

        OpenAPI shows ``deploymentId`` and ``repository_id`` as **numbers** in JSON. Sending string IDs
        commonly yields **400 Bad Request** from the API.
        """
        path = f"/api/v1/deployments/{deployment_id}/scans/search"
        did = int(deployment_id)
        rid = int(repository_id)
        lim = int(limit)

        def _core(extra: dict[str, Any]) -> dict[str, Any]:
            body: dict[str, Any] = {
                "since": since_iso,
                "limit": lim,
                **extra,
            }
            if branch:
                body["branch"] = branch
            if cursor:
                body["cursor"] = cursor
            return body

        # Every variant must include snake_case ``repository_id`` — the API returns
        # "Please provide a repository_id" if it is missing (camelCase-only bodies do not count).
        variants: tuple[dict[str, Any], ...] = (
            _core({"deploymentId": did, "repository_id": rid}),
            _core({"deployment_id": did, "repository_id": rid}),
            _core({"repository_id": rid}),
            _core({"deploymentId": did, "repository_id": str(rid)}),
            _core({"deployment_id": did, "repository_id": str(rid)}),
        )

        last_err: httpx.HTTPStatusError | None = None
        for body in variants:
            try:
                return self._post_json(path, json=body)
            except httpx.HTTPStatusError as e:
                last_err = e
                if e.response.status_code not in (400, 404, 422):
                    raise RuntimeError(_http_error_message(e)) from e
                continue
        assert last_err is not None
        raise RuntimeError(_http_error_message(last_err)) from last_err

    def get_scan(self, deployment_id: int, scan_id: int) -> dict[str, Any]:
        return self._get_json(f"/api/v1/deployments/{deployment_id}/scan/{scan_id}")

    def list_secrets(
        self,
        deployment_id: int,
        *,
        cursor: str | None = None,
        limit: int = 100,
        since: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if cursor:
            params["cursor"] = cursor
        if since:
            params["since"] = since
        path = f"/api/v1/deployments/{deployment_id}/secrets"
        if debug_log.enabled():
            debug_log.line(f"HTTP GET {path} params={params!r}")
        resp = self._get_json(path, params=params)
        if debug_log.enabled():
            findings = resp.get("findings") or []
            debug_log.line(
                f"  secrets response: {len(findings)} findings in page, cursor={resp.get('cursor')!r}"
            )
            if findings:
                s0 = findings[0]
                debug_log.line(f"  first secret keys: {debug_log.keys_and_types(s0)}")
                repo = (s0.get("repository") or {}) if isinstance(s0.get("repository"), dict) else {}
                debug_log.line(
                    f"  first secret repo.name={repo.get('name')!r} ref={s0.get('ref')!r}"
                )
        return resp

    @staticmethod
    def findings_api_url(
        deployment_slug: str,
        *,
        repos: list[str] | None = None,
        ref: str | None,
        since_epoch: float | None,
        page: int = 0,
        page_size: int = 100,
        dedup: bool = False,
        issue_type: str = "sast",
        repository_ids: list[int] | None = None,
    ) -> str:
        """Build the exact GET URL (for printing / curl). Omit ``ref`` when None."""
        ps = min(max(page_size, 100), 3000)
        q: list[tuple[str, str]] = [
            ("page", str(page)),
            ("page_size", str(ps)),
            ("dedup", str(dedup).lower()),
            ("issue_type", issue_type),
        ]
        if ref is not None:
            q.append(("ref", ref))
        if since_epoch is not None:
            q.append(("since", str(since_epoch)))
        if repository_ids:
            for rid in repository_ids:
                q.append(("repository_ids", str(int(rid))))
        elif repos:
            for repo in repos:
                q.append(("repos", repo))
        qs = urlencode(q, doseq=True)
        return f"{BASE_URL}/api/v1/deployments/{deployment_slug}/findings?{qs}"

    @staticmethod
    def scan_api_url(deployment_id: int, scan_id: int) -> str:
        return f"{BASE_URL}/api/v1/deployments/{deployment_id}/scan/{scan_id}"

    @staticmethod
    def secrets_api_url(
        deployment_id: int,
        *,
        limit: int = 100,
        since_iso: str | None = None,
    ) -> str:
        q: list[tuple[str, str]] = [("limit", str(limit))]
        if since_iso:
            q.append(("since", since_iso))
        return f"{BASE_URL}/api/v1/deployments/{deployment_id}/secrets?{urlencode(q)}"
