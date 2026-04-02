"""
Parse MR/PR URLs and normalize ``owner/repo`` project paths.

GitHub: ``github.com/<owner>/<repo>/pull/<n>``.
GitLab: ``<host>/<group>/.../<project>/-/merge_requests/<n>`` (any host).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from ref_candidates import ScmKind

_GITHUB_PATH = re.compile(
    r"^/(?P<owner>[^/]+)/(?P<repo>[^/]+)/pull/(?P<n>\d+)(?:/|$|\?)",
    re.IGNORECASE,
)
_GITLAB_PATH = re.compile(
    r"^/(?P<path>.+)/-/merge_requests/(?P<n>\d+)(?:/|$|\?)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ParsedTarget:
    """Resolved repository and MR/branch target."""

    project: str
    """Semgrep project name, typically ``owner/repo``."""

    mr_iid: int | None
    branch: str | None
    scm: ScmKind | None
    """Set when inferred from URL or explicit ``--scm`` (not ``auto``)."""


def parse_mr_url(url: str) -> ParsedTarget:
    """Parse a GitHub PR or GitLab MR URL."""
    raw = url.strip()
    if not raw:
        raise ValueError("URL is empty")

    parsed = urlparse(raw)
    if not parsed.scheme.startswith("http"):
        raise ValueError("Expected an http(s) URL")
    host = (parsed.netloc or "").lower()
    path = parsed.path or ""

    if host.endswith("github.com"):
        m = _GITHUB_PATH.match(path)
        if m:
            owner = m.group("owner")
            repo = m.group("repo")
            n = int(m.group("n"))
            return ParsedTarget(
                project=f"{owner}/{repo}",
                mr_iid=n,
                branch=None,
                scm=ScmKind.GITHUB,
            )

    m = _GITLAB_PATH.match(path)
    if m:
        path_part = m.group("path").strip("/")
        n = int(m.group("n"))
        return ParsedTarget(
            project=path_part,
            mr_iid=n,
            branch=None,
            scm=ScmKind.GITLAB,
        )

    raise ValueError(
        "Unrecognized MR URL. Use a GitHub PR URL (github.com/.../pull/N) or "
        "GitLab MR URL (…/-/merge_requests/N)."
    )


def resolve_scm(user_scm: str, parsed: ParsedTarget | None) -> ScmKind:
    """Resolve ``auto`` to a concrete SCM for MR ref candidates."""
    if user_scm == "github":
        return ScmKind.GITHUB
    if user_scm == "gitlab":
        return ScmKind.GITLAB
    if user_scm != "auto":
        raise ValueError(f"Unknown --scm value: {user_scm!r}")

    if parsed and parsed.scm is not None:
        return parsed.scm
    return ScmKind.GITHUB
