"""新 PR 的元数据：受理人、标签、里程碑、项目看板、（必要时）审查者。

在 PR-Agent 之前跑，保证「先安排、再评审」。里程碑和项目运行时查，
容器不存在就跳过，不硬填不存在的值。
"""

import json
import os
import re
import urllib.request

API = "https://api.github.com"
ALLOWED = {"documentation", "github_actions", "python", "bug", "question", "enhancement"}

# 分支名 issue-42 / fix/issue-42，或标题里带 #42
ISSUE_REF = re.compile(r"issue[-_/](\d+)|#(\d+)", re.I)
# GitHub 只认这些词后面的编号才会把 PR 关联到议题
CLOSING = re.compile(r"\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?)\s*#(\d+)\b", re.I)


def closing_issues(body: str) -> set[int]:
    return {int(n) for n in CLOSING.findall(body or "")}


def referenced_issue(pr: dict) -> int:
    """从分支名找议题号，找不到再看标题。

    「开发」栏只能靠 PR 正文里的 closing 关键字建立，没有直接建链接的接口，
    所以这里只负责把编号认准，剩下的交给 GitHub 自己关联。
    """
    head = str((pr.get("head") or {}).get("ref") or "")
    match = ISSUE_REF.search(head) or ISSUE_REF.search(str(pr.get("title") or ""))
    if not match:
        return 0
    return int(match.group(1) or match.group(2) or 0)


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


def graphql(query: str, variables: dict | None = None) -> dict:
    """项目看板只有 GraphQL 能写。"""
    req = urllib.request.Request(
        API + "/graphql",
        data=json.dumps({"query": query, "variables": variables or {}}).encode(),
        method="POST",
        headers={
            "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read() or b"{}")
    except Exception as exc:
        print(f"::warning title=GraphQL 请求失败::{type(exc).__name__}: {exc}")
        return {}


def first_open_milestone(repo: str) -> int:
    """仓库里第一个未关闭里程碑的编号；没有就返回 0，不硬填。"""
    items = gh_json(f"/repos/{repo}/milestones?state=open&per_page=1")
    for item in items or []:
        if item.get("number"):
            return int(item["number"])
    return 0


def repo_project_id(repo: str) -> str:
    """仓库关联的第一个 Projects v2 的 id；没有就返回空串。"""
    owner, _, name = repo.partition("/")
    data = graphql(
        "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){"
        "projectsV2(first:1){nodes{id}}}}",
        {"owner": owner, "name": name},
    )
    nodes = (((data.get("data") or {}).get("repository") or {}).get("projectsV2") or {}).get("nodes") or []
    return str(nodes[0]["id"]) if nodes and nodes[0].get("id") else ""


def add_to_project(project_id: str, content_id: str) -> int:
    data = graphql(
        "mutation($project:ID!,$content:ID!){addProjectV2ItemById("
        "input:{projectId:$project,contentId:$content}){item{id}}}",
        {"project": project_id, "content": content_id},
    )
    return 0 if (data.get("data") or {}).get("addProjectV2ItemById") else 1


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
    milestone = first_open_milestone(repo)
    project = repo_project_id(repo)
    linked = referenced_issue(pr)
    plan = {
        "repo": repo,
        "pr": number,
        "author": author,
        "assignee": owner,
        "labels": labels,
        "milestone": milestone,
        "project": bool(project),
        "linked_issue": linked,
        "reviewer": owner if author != owner else None,
    }
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    if os.environ.get("DRY_RUN") == "1":
        return 0

    patch = {"assignees": [owner]}
    if milestone:
        patch["milestone"] = milestone
    gh("PATCH", f"/repos/{repo}/issues/{number}", patch)
    if labels:
        gh("POST", f"/repos/{repo}/issues/{number}/labels", {"labels": labels})
    if project and pr.get("node_id"):
        add_to_project(project, pr["node_id"])
    body = pr.get("body") or ""
    if linked and linked not in closing_issues(body):
        target = gh_json(f"/repos/{repo}/issues/{linked}")
        # issues 接口对 PR 也返回数据，加一道判断：只关联真正的议题
        if target and not target.get("pull_request"):
            gh(
                "PATCH",
                f"/repos/{repo}/pulls/{number}",
                # 只追加一行，作者写的正文一个字不动
                {"body": (body.rstrip() + f"\n\nFixes #{linked}").lstrip()},
            )
    # GitHub 不允许请求 PR 作者本人做审查者，作者是所有者时跳过
    if plan["reviewer"]:
        gh("POST", f"/repos/{repo}/pulls/{number}/requested_reviewers", {"reviewers": [owner]})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
