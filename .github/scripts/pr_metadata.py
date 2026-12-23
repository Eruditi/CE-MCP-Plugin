"""新 PR 的元数据：按改动文件补标签，并把 PR 关联到议题。

在 PR-Agent 之前跑，保证「先安排、再评审」。标签先按改动文件推类别，
再跟仓库真实标签取交集——仓库没有的标签不打，标签清单变动也不会让本脚本失效。

「开发」栏没有直接建链接的接口：GitHub 只认 PR 正文里的 closing 关键字
（Fixes / Closes / Resolves #N）。这里只负责把编号认准、缺时补一行，
作者写的其他正文一个字不动。
"""

import json
import os
import re
import urllib.request

API = "https://api.github.com"

# 分支名 issue-42 / fix/issue-42、标题或正文里的 #42
ISSUE_REF = re.compile(r"issue[-_/](\d+)|#(\d+)", re.I)
# GitHub 只认这些词后面的编号才会把 PR 关联到议题
CLOSING = re.compile(r"\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?)\s*#(\d+)\b", re.I)


def closing_issues(body: str) -> set[int]:
    """正文里已有的 closing 引用：这些 GitHub 自己会关联，不用补。"""
    return {int(n) for n in CLOSING.findall(body or "")}


def referenced_issue(pr: dict) -> int:
    """认出 PR 想关联的议题号，认不出返回 0，不做猜测式关联。

    顺序：分支名 / 标题 → 正文里的裸引用。正文写了 #42 却没写 closing 词时
    GitHub 不会建关联，补一行即可；已被 closing 覆盖的编号跳过。
    """
    head = str((pr.get("head") or {}).get("ref") or "")
    match = ISSUE_REF.search(head) or ISSUE_REF.search(str(pr.get("title") or ""))
    if match:
        return int(match.group(1) or match.group(2) or 0)

    body = str(pr.get("body") or "")
    already = closing_issues(body)
    for ref in ISSUE_REF.finditer(body):
        num = int(ref.group(1) or ref.group(2) or 0)
        if num and num not in already:
            return num
    return 0


def label_categories(files: list[str]) -> list[str]:
    """按改动文件路径推标签类别；未覆盖的路径不打标签。"""
    picked: set[str] = set()
    for name in files:
        if name.startswith(".github/"):
            picked.add("github_actions")
        elif name.endswith((".c", ".h", ".cpp", ".cc", ".sln", ".vcxproj")):
            picked.add("c++")
        elif name.endswith(".md"):
            picked.add("documentation")
        elif name.startswith("mcp_server/") and name.endswith(".py"):
            picked.add("python")
    return sorted(picked)


def repo_labels(repo: str) -> set[str]:
    """仓库真实标签名；取不到就返回空集，宁可少打也不硬造。"""
    raw = gh_json(f"/repos/{repo}/labels?per_page=100") or []
    return {str(item["name"]) for item in raw if item.get("name")}


def labels_for(files: list[str], allowed: set[str]) -> list[str]:
    return sorted(set(label_categories(files)) & allowed)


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


def gh_json(path: str):
    """读接口：拿不到就返回 None，元数据补不上不该让整步变红。"""
    req = urllib.request.Request(
        API + path,
        headers={
            "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read() or b"null")
    except Exception:
        return None


def main() -> int:
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        event = json.load(fh)

    pr = event.get("pull_request") or {}
    if not pr:
        print("skip: not a pull request event")
        return 0

    repo = event["repository"]["full_name"]
    number = pr["number"]

    files = [f["filename"] for f in pr.get("_files") or []] or [
        f["filename"]
        for f in gh_json(f"/repos/{repo}/pulls/{number}/files?per_page=100") or []
    ]

    labels = labels_for(files, repo_labels(repo))
    linked = referenced_issue(pr)
    plan = {
        "repo": repo,
        "pr": number,
        "labels": labels,
        "linked_issue": linked,
    }
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    if os.environ.get("DRY_RUN") == "1":
        return 0

    if labels:
        gh("POST", f"/repos/{repo}/issues/{number}/labels", {"labels": labels})
    if linked and linked not in closing_issues(pr.get("body") or ""):
        target = gh_json(f"/repos/{repo}/issues/{linked}")
        # issues 接口对 PR 也返回数据，加一道判断：只关联真正的议题
        if target and not target.get("pull_request"):
            body = pr.get("body") or ""
            gh(
                "PATCH",
                f"/repos/{repo}/pulls/{number}",
                # 只追加一行，作者写的正文一个字不动
                {"body": (body.rstrip() + f"\n\nFixes #{linked}").lstrip()},
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())