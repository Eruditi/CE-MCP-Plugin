"""PR 元数据：受理人、审查者、标签、里程碑、项目看板、关联议题。

在评审之前跑，保证「先安排、再评审」。pull_request 与 issue_comment 事件都会跑：
新更新或新回复时按当前文件、标题、关联议题重新对账标签（看情况增删），
并把可填字段一次填满。人工标签与评审机器人打的 Review effort 一律不碰。
"""

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"

ISSUE_REF = re.compile(r"issue[-_/](\d+)|#(\d+)", re.I)
CLOSING = re.compile(r"\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?)\s*#(\d+)\b", re.I)

# 本脚本负责的标签：对账时只在这些里面增删，Review effort 与人工标签一律不碰
MANAGED = {
    "documentation", "github_actions", "python", "c++", "dependencies",
    "bug", "enhancement", "question", "Possible security concern",
}
DEPENDENCY_FILES = {
    "pyproject.toml", "package.json", "package-lock.json",
    "poetry.lock", "Pipfile", "environment.yml",
}
# 标题/分支关键词 -> 标签（小写比对，最后按仓库真实标签名落地）
TITLE_RULES = (
    (re.compile(r"fix|hotfix|bug|crash|error|regression", re.I), ("bug",)),
    (re.compile(r"feat|feature|support|add\b", re.I), ("enhancement",)),
    (re.compile(r"doc|readme|typo|changelog", re.I), ("documentation",)),
    (re.compile(r"secur|vuln|cve|auth|token|secret", re.I), ("possible security concern",)),
    (re.compile(r"dependabot|bump\b|upgrade", re.I), ("dependencies",)),
)


def closing_issues(body: str) -> set[int]:
    return {int(n) for n in CLOSING.findall(body or "")}


def referenced_issue(pr: dict) -> int:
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


def extra_labels(repo: str, pr: dict, linked: int) -> list[str]:
    """标题/分支关键词 + 关联议题的标签，补上文件类别推不出的分类。"""
    text = f"{pr.get('title') or ''} {(pr.get('head') or {}).get('ref') or ''}"
    picked: set[str] = set()
    for pattern, names in TITLE_RULES:
        if pattern.search(text):
            picked.update(names)
    if linked:
        issue = gh_json(f"/repos/{repo}/issues/{linked}") or {}
        for item in issue.get("labels") or []:
            name = str((item or {}).get("name") or "")
            if name.lower() in {m.lower() for m in MANAGED}:
                picked.add(name.lower())
    return sorted(picked)


def current_labels(repo: str, number: int) -> list[str]:
    raw = gh_json(f"/repos/{repo}/issues/{number}/labels?per_page=100") or []
    return [str(item.get("name") or "") for item in raw if item.get("name")]


def repo_labels(repo: str) -> dict[str, str]:
    """仓库真实标签：小写名 -> 原始名。"""
    raw = gh_json(f"/repos/{repo}/labels?per_page=100") or []
    return {
        str(item["name"]).strip().lower(): str(item["name"]).strip()
        for item in raw if item.get("name")
    }


def first_open_milestone(repo: str) -> int:
    items = gh_json(f"/repos/{repo}/milestones?state=open&per_page=1") or []
    for item in items:
        if item.get("number"):
            return int(item["number"])
    return 0


def graphql(query: str, variables: dict | None = None) -> dict:
    return gh("POST", "/graphql", {"query": query, "variables": variables or {}}) or {}


def repo_project_id(repo: str) -> str:
    owner, _, name = repo.partition("/")
    data = graphql(
        "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){"
        "projectsV2(first:1){nodes{id}}}}",
        {"owner": owner, "name": name},
    )
    if data.get("errors"):
        print(f"::warning title=项目清单取不到::{data['errors']}")
        return ""
    nodes = (((data.get("data") or {}).get("repository") or {}).get("projectsV2") or {}).get("nodes") or []
    return str(nodes[0]["id"]) if nodes and nodes[0].get("id") else ""


def add_to_project(project_id: str, content_id: str) -> None:
    data = graphql(
        "mutation($project:ID!,$content:ID!){addProjectV2ItemById("
        "input:{projectId:$project,contentId:$content}){item{id}}}",
        {"project": project_id, "content": content_id},
    )
    if data.get("errors"):
        print(f"::warning title=未加入项目::{data['errors']}")


def gh(method: str, path: str, payload: dict | None = None):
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
            body = resp.read()
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        print(f"::warning title=API {method} {path}::{exc.code}")
        return None
    except Exception as exc:
        print(f"::warning title=API {method} {path}::{type(exc).__name__}")
        return None


def gh_json(path: str):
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

    repo = event["repository"]["full_name"]
    if event.get("pull_request"):
        pr = event["pull_request"]
        number = pr["number"]
    elif (event.get("issue") or {}).get("pull_request") and event.get("comment"):
        number = int(event["issue"]["number"])
        pr = gh_json(f"/repos/{repo}/pulls/{number}") or {}
    else:
        print("skip: not a pull request or PR comment event")
        return 0
    if not pr:
        print("skip: pull request detail unavailable")
        return 0

    files = [f["filename"] for f in pr.get("_files") or []] or [
        f["filename"]
        for f in gh_json(f"/repos/{repo}/pulls/{number}/files?per_page=100") or []
    ]
    allowed = repo_labels(repo)
    linked = referenced_issue(pr)
    wanted = set(label_categories(files)) | set(extra_labels(repo, pr, linked))
    labels = sorted({allowed[name.lower()] for name in wanted if name.lower() in allowed})
    current = current_labels(repo, number)
    owner = event["repository"]["owner"]["login"]
    author = str((pr.get("user") or {}).get("login") or "")
    want_reviewer = bool(author) and author != owner
    managed_low = {m.lower() for m in MANAGED}
    want = {name.lower() for name in labels}
    have = {name.lower() for name in current}
    milestone = first_open_milestone(repo)
    project = repo_project_id(repo)
    plan = {
        "repo": repo, "pr": number, "labels": labels,
        "labels_to_add": [name for name in labels if name.lower() not in have],
        "labels_to_drop": [name for name in current if name.lower() in managed_low and name.lower() not in want],
        "assignee": owner, "reviewer": owner if want_reviewer else None,
        "milestone": milestone, "project": bool(project), "linked_issue": linked,
    }
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    if os.environ.get("DRY_RUN") == "1":
        return 0

    patch = {"assignees": [owner]}
    if milestone:
        patch["milestone"] = milestone
    gh("PATCH", f"/repos/{repo}/issues/{number}", patch)
    for name in plan["labels_to_drop"]:
        gh("DELETE", f"/repos/{repo}/issues/{number}/labels/{urllib.parse.quote(name, safe='')}")
    if plan["labels_to_add"]:
        gh("POST", f"/repos/{repo}/issues/{number}/labels", {"labels": plan["labels_to_add"]})
    if want_reviewer:
        gh("POST", f"/repos/{repo}/pulls/{number}/requested_reviewers", {"reviewers": [owner]})
    else:
        print("::notice title=审查者留空::作者即唯一协作者，GitHub 不允许请求自己审查（422）")
    if project and pr.get("node_id"):
        add_to_project(project, pr["node_id"])
    if linked and linked not in closing_issues(pr.get("body") or ""):
        target = gh_json(f"/repos/{repo}/issues/{linked}")
        if target and not target.get("pull_request"):
            body = pr.get("body") or ""
            gh("PATCH", f"/repos/{repo}/pulls/{number}",
               {"body": (body.rstrip() + f"\n\nFixes #{linked}").lstrip()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
