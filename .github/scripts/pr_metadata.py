"""新 PR 的元数据：受理人、审查者、标签，并把 PR 关联到议题。

在 PR-Agent 之前跑，保证「先安排、再评审」。标签先按改动文件推类别，
再跟仓库真实标签取交集——仓库没有的标签不打，标签清单变动也不会让本脚本失效。
标签按「期望集合 vs 现有集合」对账：PR 改了文件后旧类别会被撤掉，不只是往后追加。

「开发」栏没有直接建链接的接口：GitHub 只认 PR 正文里的 closing 关键字
（Fixes / Closes / Resolves #N）。这里只负责把编号认准、缺时补一行，
作者写的其他正文一个字不动。
"""

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"

# 分支名 issue-42 / fix/issue-42、标题或正文里的 #42
ISSUE_REF = re.compile(r"issue[-_/](\d+)|#(\d+)", re.I)
# GitHub 只认这些词后面的编号才会把 PR 关联到议题
CLOSING = re.compile(r"\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?)\s*#(\d+)\b", re.I)

# 本脚本负责的标签：更新时只在这几个里面增删，Review effort、人工打的标签一律不碰
MANAGED = {"documentation", "github_actions", "python", "c++", "dependencies"}
# 依赖清单按文件名认，不按后缀：改 requirements.txt 的 PR 以前一个标签都拿不到
DEPENDENCY_FILES = {
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "poetry.lock",
    "Pipfile",
    "environment.yml",
}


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
        base = name.rsplit("/", 1)[-1]
        if name.startswith(".github/"):
            picked.add("github_actions")
        elif base in DEPENDENCY_FILES or (base.startswith("requirements") and base.endswith(".txt")):
            picked.add("dependencies")
        elif name.endswith((".c", ".h", ".cpp", ".cc", ".sln", ".vcxproj")):
            picked.add("c++")
        elif name.endswith(".md"):
            picked.add("documentation")
        elif name.startswith("mcp_server/") and name.endswith(".py"):
            picked.add("python")
    return sorted(picked)


def current_labels(repo: str, number: int) -> list[str]:
    """PR 现有标签：取不到就当空集，对账退化成只追加，不会误删。"""
    raw = gh_json(f"/repos/{repo}/issues/{number}/labels?per_page=100") or []
    return [str(item.get("name") or "") for item in raw if item.get("name")]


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
    current = current_labels(repo, number)
    linked = referenced_issue(pr)
    owner = event["repository"]["owner"]["login"]
    author = str((pr.get("user") or {}).get("login") or "")
    # 作者就是仓库里唯一的协作者时，请求自审会被 GitHub 直接拒（422
    # Review cannot be requested from pull request author），只能留空
    want_reviewer = bool(author) and author != owner
    # 比较统一按小写：标签名大小写不一致时不该出现「删掉再加回」的往返
    want = {name.lower() for name in labels}
    have = {name.lower() for name in current}
    plan = {
        "repo": repo,
        "pr": number,
        "labels": labels,
        "labels_to_add": [name for name in labels if name.lower() not in have],
        "labels_to_drop": [
            name for name in current if name.lower() in MANAGED and name.lower() not in want
        ],
        "assignee": owner,
        "reviewer": owner if want_reviewer else None,
        "linked_issue": linked,
    }
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    if os.environ.get("DRY_RUN") == "1":
        return 0

    # 先安排：受理人（以前这里被当成死代码删了，PR 侧栏一直是空的）
    gh("PATCH", f"/repos/{repo}/issues/{number}", {"assignees": [owner]})
    for name in plan["labels_to_drop"]:
        gh("DELETE", f"/repos/{repo}/issues/{number}/labels/{urllib.parse.quote(name, safe='')}")
    if plan["labels_to_add"]:
        gh("POST", f"/repos/{repo}/issues/{number}/labels", {"labels": plan["labels_to_add"]})
    if want_reviewer:
        gh("POST", f"/repos/{repo}/pulls/{number}/requested_reviewers", {"reviewers": [owner]})
    else:
        print("::notice title=审查者留空::作者即唯一协作者，GitHub 不允许请求自己审查（422）")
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