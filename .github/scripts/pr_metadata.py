"""新 PR 的元数据：受理人、标签、（必要时）审查者。

在 PR-Agent 之前跑，保证「先安排、再评审」。仓库没有里程碑、Projects 也不可用，
这两项不处理，避免填不存在的值。
"""

import json
import os
import urllib.request

API = "https://api.github.com"
ALLOWED = {"documentation", "github_actions", "python", "bug", "question", "enhancement"}


def labels_for(files: list[str]) -> list[str]:
    picked: set[str] = set()
    for name in files:
        if name.startswith(".github/"):
            picked.add("github_actions")
        elif name.endswith(".md"):
            picked.add("documentation")
        elif name.startswith("mcp_server/") and name.endswith(".py"):
            picked.add("python")
    return sorted(picked & ALLOWED)


def gh(method: str, path: str, payload: dict | None = None) -> int:
    req = urllib.request.Request(
        API + path,
        data=json.dumps(payload).encode() if payload else None,
        method=method,
        headers={
            "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def main() -> int:
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        event = json.load(fh)

    pr = event.get("pull_request") or {}
    if not pr:
        print("skip: not a pull request event")
        return 0

    repo = event["repository"]["full_name"]
    owner = event["repository"]["owner"]["login"]
    number = pr["number"]
    author = (pr.get("user") or {}).get("login", "")

    files = [f["filename"] for f in pr.get("_files", [])]
    if not files:
        req = urllib.request.Request(
            f"{API}/repos/{repo}/pulls/{number}/files?per_page=100",
            headers={
                "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
                "Accept": "application/vnd.github+json",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            files = [f["filename"] for f in json.loads(resp.read())]

    labels = labels_for(files)
    plan = {
        "repo": repo,
        "pr": number,
        "author": author,
        "assignee": owner,
        "labels": labels,
        "reviewer": owner if author != owner else None,
        "note": "仓库无里程碑、Projects 不可用，两项跳过",
    }
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    if os.environ.get("DRY_RUN") == "1":
        return 0

    gh("PATCH", f"/repos/{repo}/issues/{number}", {"assignees": [owner]})
    if labels:
        gh("POST", f"/repos/{repo}/issues/{number}/labels", {"labels": labels})
    # GitHub 不允许请求 PR 作者本人做审查者，作者是所有者时跳过
    if plan["reviewer"]:
        gh("POST", f"/repos/{repo}/pulls/{number}/requested_reviewers", {"reviewers": [owner]})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
