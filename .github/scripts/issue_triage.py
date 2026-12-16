"""新议题自动分类 + 初步回复。

读 GITHUB_EVENT_PATH 里的 issues 事件，调 OpenAI 兼容接口拿到分类与回复，
再发评论、打标签。DRY_RUN=1 时只打印结果，不发任何请求。
"""

import json
import os
import re
import urllib.request

API = "https://api.github.com"
ALLOWED = {"bug", "documentation", "question", "enhancement", "invalid"}
PROMPT = """你在帮这个仓库的维护者处理一条新议题。
任务：
1. 从这些标签里挑 1-2 个最贴切的：bug、documentation、question、enhancement、invalid
2. 写一条直接发给议题提出者的中文回复，120 字以内：点明问题是什么、缺哪些信息、或下一步怎么做
要求：用第二人称对提出者说，直接、不客套、不承诺修复时间、不透露自己是自动程序。
你能做的只有：请对方补信息、给排查或临时规避步骤、说明会按什么标准处理；不要要求提出者去改文档或代码。
只输出 JSON：{"labels":["bug"],"comment":"..."}"""


def llm(title: str, body: str) -> dict:
    payload = {
        "model": os.environ.get("MODEL", "sensenova-6.8-flash-lite"),
        "messages": [
            {"role": "system", "content": PROMPT},
            {"role": "user", "content": f"标题：{title}\n\n正文：\n{body[:6000]}"},
        ],
        "max_tokens": 800,
        "temperature": 0.2,
    }
    req = urllib.request.Request(
        os.environ["API_BASE"].rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": "Bearer " + os.environ["LLM_KEY"],
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read())
    text = data["choices"][0]["message"]["content"] or ""
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        raise ValueError(f"模型没有返回 JSON：{text[:200]}")
    return json.loads(match.group(0))


def gh(method: str, path: str, payload: dict | None = None) -> None:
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
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()


def main() -> int:
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        event = json.load(fh)

    issue = event.get("issue") or {}
    if not issue or (issue.get("user") or {}).get("type") == "Bot":
        print("skip: not a human issue")
        return 0

    repo = event["repository"]["full_name"]
    number = issue["number"]
    result = llm(issue.get("title") or "", issue.get("body") or "")
    labels = [x for x in result.get("labels", []) if x in ALLOWED][:2]
    comment = (result.get("comment") or "").strip()

    print(json.dumps({"repo": repo, "issue": number, "labels": labels, "comment": comment},
                     ensure_ascii=False, indent=2))
    if os.environ.get("DRY_RUN") == "1" or not comment:
        return 0

    # 先安排（受理人、标签），再回复
    owner = event["repository"]["owner"]["login"]
    gh("PATCH", f"/repos/{repo}/issues/{number}", {"assignees": [owner]})
    if labels:
        gh("POST", f"/repos/{repo}/issues/{number}/labels", {"labels": labels})
    gh("POST", f"/repos/{repo}/issues/{number}/comments", {"body": comment})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
