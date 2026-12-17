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


FALLBACK_REPLY = (
    "收到，这条已经记录下来了。维护者看到后会跟进；"
    "如果方便，补一下复现步骤和版本号会更快定位。"
)


def _ask(payload: dict) -> dict:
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


def llm(title: str, body: str) -> dict:
    payload = {
        "model": os.environ["MODEL"],
        "messages": [
            {"role": "system", "content": PROMPT},
            {"role": "user", "content": f"标题：{title}\n\n正文：\n{body[:6000]}"},
        ],
        "max_tokens": 800,
        "temperature": 0.2,
    }
    # 接口抖动、模型偶尔回非 JSON：重试一次再放弃，别让一条议题因为一次超时就没人回
    for attempt in (1, 2):
        try:
            return _ask(payload)
        except (OSError, ValueError, KeyError):
            if attempt == 2:
                raise


def pick_labels(raw) -> list[str]:
    """把模型给的标签收敛成能直接用的标签名。

    模型偶尔把 labels 写成字符串（"bug"）或大小写不统一（"Bug"）：前者按字符
    遍历会被拆成 'b'、'u'、'g'，一个都匹配不上，标签全丢；后者精确比对同样匹配
    不上。两种情况都不报错，议题只剩一条评论、没有分类，日志里也看不出问题。
    这里统一按小写比对，丢掉不认识的标签，最多留两个。
    """
    if isinstance(raw, str):
        candidates = [raw]
    elif isinstance(raw, (list, tuple)):
        candidates = list(raw)
    else:
        candidates = []

    picked: list[str] = []
    for item in candidates:
        name = str(item).strip().lower()
        if name in ALLOWED and name not in picked:
            picked.append(name)
    return picked[:2]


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
    try:
        result = llm(issue.get("title") or "", issue.get("body") or "")
        labels = pick_labels(result.get("labels"))
        comment = (result.get("comment") or "").strip()
        if result.get("labels") and not labels:
            # 模型给了标签但一个都没对上，别让它悄悄消失
            print(f"::warning title=标签未识别::模型给出的标签 {result.get('labels')!r} 不在可选范围内")
    except Exception as exc:  # 模型侧怎么坏，议题也得有人回
        print(f"::warning title=议题自动分类未完成::{type(exc).__name__}: {exc}")
        labels, comment = [], ""

    if not comment:
        comment = FALLBACK_REPLY

    print(json.dumps({"repo": repo, "issue": number, "labels": labels, "comment": comment},
                     ensure_ascii=False, indent=2))
    if os.environ.get("DRY_RUN") == "1":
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
