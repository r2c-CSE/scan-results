"""
Git ref strings for Semgrep ``ListFindings`` ``ref`` query parameter.

OpenAPI examples use GitHub-style ``refs/pull/<n>/merge``. GitLab MR refs are
often ``refs/merge-requests/<iid>/head`` or ``refs/merge-requests/<iid>/merge``.
"""

from __future__ import annotations

from enum import Enum
from typing import Iterable


class ScmKind(str, Enum):
    GITHUB = "github"
    GITLAB = "gitlab"


def normalize_branch_ref(branch: str) -> str:
    """
    Turn a user branch name into a full ref when needed.
    If `branch` already looks like a full ref (refs/...), return it unchanged.
    """
    b = branch.strip()
    if not b:
        raise ValueError("branch must be non-empty")
    if b.startswith("refs/"):
        return b
    return f"refs/heads/{b}"


def canonical_ref_name(ref: str | None) -> str:
    """
    Normalize ref strings for equality checks.

    ListFindings responses often use a short branch (``feature/foo``) while queries
    may use ``refs/heads/feature/foo`` — treat those as the same ref.
    """
    if ref is None:
        return ""
    r = str(ref).strip()
    if not r:
        return ""
    if r.startswith("refs/"):
        return r
    return f"refs/heads/{r}"


def source_branch_query_refs(source_branch_for_mr: str) -> list[str]:
    """
    Ref values to try for ``ListFindings(ref=…)`` when the user gives a source branch.

    Semgrep may index either the full ``refs/heads/<branch>`` form or the short
    branch name only; trying both avoids empty results when one form is wrong.
    """
    b = source_branch_for_mr.strip()
    if not b:
        return []
    full = normalize_branch_ref(b)
    out: list[str] = [full]
    if full.startswith("refs/heads/"):
        short = full[len("refs/heads/") :]
        if short and short not in out:
            out.append(short)
    return out


def ref_candidates_for_mr(scm: ScmKind, mr_iid: int) -> list[str]:
    """Ordered list of refs to try for an MR/PR number."""
    n = int(mr_iid)
    if scm == ScmKind.GITHUB:
        return [
            f"refs/pull/{n}/merge",
            f"refs/pull/{n}/head",
        ]
    # GitLab uses hyphenated paths; some Semgrep/Git mirrors also surface underscore form.
    return [
        f"refs/merge-requests/{n}/head",
        f"refs/merge-requests/{n}/merge",
        f"refs/merge_requests/{n}/head",
        f"refs/merge_requests/{n}/merge",
    ]


def ref_candidates(
    scm: ScmKind | None,
    *,
    mr_iid: int | None = None,
    branch: str | None = None,
    source_branch_for_mr: str | None = None,
) -> list[str]:
    """
    Build candidate refs for ListFindings.

    - MR/PR mode: try provider-specific refs (see `ref_candidates_for_mr`).
      If ``source_branch_for_mr`` is set (GitLab/GitHub **source branch**),
      ``refs/heads/<branch>`` is tried **first** — Semgrep often stores MR
      findings there instead of ``refs/merge-requests/<iid>/head``.
    - Branch mode: single normalized `refs/heads/...` or existing `refs/...`.
    """
    if mr_iid is not None and branch is not None:
        raise ValueError("Specify at most one of mr_iid or branch")
    if branch is not None and source_branch_for_mr:
        raise ValueError("source_branch_for_mr is only valid with mr_iid, not --branch mode")
    if mr_iid is not None:
        if scm is None:
            raise ValueError("scm is required when mr_iid is set")
        ordered: list[str] = []
        if source_branch_for_mr:
            ordered.extend(source_branch_query_refs(source_branch_for_mr))
        ordered.extend(ref_candidates_for_mr(scm, mr_iid))
        return list(_uniq_keep_order(ordered))
    if branch is not None:
        return [normalize_branch_ref(branch)]
    raise ValueError("Either mr_iid or branch is required")


def _uniq_keep_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out
