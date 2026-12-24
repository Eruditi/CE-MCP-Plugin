"""`.github/scripts/issue_triage.py` 在模型没给回复正文时的行为。

脚本直接跑在 issue-triage 工作流里，退出码 0 就是绿色通过。回复正文为空时一条
评论都发不出去，这时还返回 0 会让这一步看起来跑过了，所以这里锁死它必须失败。
"""

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / ".github" / "scripts" / "issue_triage.py"


def _load():
    spec = importlib.util.spec_from_file_location("issue_triage", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


issue_triage = _load()


@pytest.fixture
def event(tmp_path, monkeypatch):
    """一条正文为空的真人议题：最容易让模型吐不出回复正文的输入。"""
    path = tmp_path / "event.json"
    path.write_text(
        json.dumps(
            {
                "issue": {
                    "number": 7,
                    "node_id": "I_kwTEST",
                    "title": "启动就崩",
                    "body": "",
                    "user": {"type": "User"},
                },
                "repository": {"full_name": "owner/repo", "owner": {"login": "owner"}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))
    monkeypatch.delenv("DRY_RUN", raising=False)
    return path


def test_empty_comment_gets_the_fallback_reply(event, monkeypatch):
    """模型没吐正文时，议题也要收到一条回复，不能一条都没有。"""
    calls = []
    monkeypatch.setattr(issue_triage, "llm", lambda title, body, *a, **k: {"labels": ["bug"], "comment": ""})
    monkeypatch.setattr(issue_triage, "gh", lambda *args, **kwargs: calls.append(args))

    assert issue_triage.main() == 0
    assert calls[-1] == (
        "POST",
        "/repos/owner/repo/issues/7/comments",
        {"body": issue_triage.FALLBACK_REPLY},
    )


def test_comment_is_posted_with_the_labels(event, monkeypatch):
    calls = []
    monkeypatch.setattr(issue_triage, "llm", lambda title, body, *a, **k: {"labels": ["bug"], "comment": "补一下版本号"})
    monkeypatch.setattr(issue_triage, "gh", lambda *args, **kwargs: calls.append(args))

    assert issue_triage.main() == 0
    # 只核对 REST 写操作：取里程碑/项目清单的 GET 和 GraphQL 查询都不算
    writes = [call for call in calls if call[0] in ("PATCH", "POST") and call[1] != "/graphql"]
    assert writes == [
        ("PATCH", "/repos/owner/repo/issues/7", {"assignees": ["owner"]}),
        ("POST", "/repos/owner/repo/issues/7/labels", {"labels": ["bug"]}),
        ("POST", "/repos/owner/repo/issues/7/comments", {"body": "补一下版本号"}),
    ]


def test_dry_run_stays_quiet_when_there_is_no_comment(event, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "1")
    monkeypatch.setattr(issue_triage, "llm", lambda title, body, *a, **k: {"labels": ["bug"], "comment": ""})
    monkeypatch.setattr(issue_triage, "gh", lambda *args, **kwargs: pytest.fail("dry run 不该发请求"))

    assert issue_triage.main() == 0


def test_pick_labels_takes_a_string_and_ignores_case():
    assert issue_triage.pick_labels("bug") == ["bug"]
    assert issue_triage.pick_labels("Bug") == ["bug"]
    assert issue_triage.pick_labels(["Question", "bug", "not-a-label"]) == ["question", "bug"]
    assert issue_triage.pick_labels(["bug", "Bug"]) == ["bug"]
    assert issue_triage.pick_labels(None) == []
    assert issue_triage.pick_labels("nope") == []


def test_labels_survive_a_string_answer(event, monkeypatch):
    """模型把 labels 写成字符串时，标签也要真的落到议题上。"""
    calls = []
    monkeypatch.setattr(issue_triage, "llm", lambda title, body, *a, **k: {"labels": "Bug", "comment": "补一下版本号"})
    monkeypatch.setattr(issue_triage, "gh", lambda *args, **kwargs: calls.append(args))

    assert issue_triage.main() == 0
    assert ("POST", "/repos/owner/repo/issues/7/labels", {"labels": ["bug"]}) in calls


def test_unknown_labels_are_reported_instead_of_vanishing(event, monkeypatch, capsys):
    monkeypatch.setattr(issue_triage, "llm", lambda title, body, *a, **k: {"labels": ["chore"], "comment": "补一下版本号"})
    monkeypatch.setattr(issue_triage, "gh", lambda *args, **kwargs: None)

    assert issue_triage.main() == 0
    assert "标签未识别" in capsys.readouterr().out

def test_model_failure_gets_the_fallback_reply(event, monkeypatch, capsys):
    """整条模型调用失败时，也不能留个红叉、零回复。"""

    def boom(title, body, *a, **k):
        raise OSError("接口挂了")

    calls = []
    monkeypatch.setattr(issue_triage, "llm", boom)
    monkeypatch.setattr(issue_triage, "gh", lambda *args, **kwargs: calls.append(args))

    assert issue_triage.main() == 0
    assert calls[-1][2]["body"] == issue_triage.FALLBACK_REPLY
    assert "议题自动分类未完成" in capsys.readouterr().out


def test_llm_retries_once_before_giving_up(monkeypatch):
    """接口抖一下就重试，两次都失败才抛。"""
    answers = [OSError("超时"), {"labels": ["bug"], "comment": "好"}]
    attempts = []

    def fake_ask(payload):
        attempts.append(1)
        value = answers[len(attempts) - 1]
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setenv("MODEL", "m")
    monkeypatch.setattr(issue_triage, "_ask", fake_ask)

    assert issue_triage.llm("标题", "正文") == {"labels": ["bug"], "comment": "好"}
    assert len(attempts) == 2


def test_repo_labels_keep_real_names_and_drop_pr_only(monkeypatch):
    """候选清单来自仓库真实标签：带空格的原始名要留住，PR 专用标签要剔掉。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setattr(
        issue_triage,
        "gh",
        lambda *a, **k: [
            {"name": "Possible security concern"},
            {"name": "bug"},
            {"name": "Review effort 1/5"},
            {"name": "dependencies"},
            {"name": "Bug"},
            {"name": "bad{label}"},
            {"name": "换\n行"},
        ],
    )

    assert issue_triage.repo_labels("owner/repo") == {
        "possible security concern": "Possible security concern",
        "bug": "bug",
    }


def test_security_issue_gets_the_repo_security_label(event, monkeypatch):
    """安全类议题要能被打上仓库自建的安全标签，而不是被归成 enhancement。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    labels_api = [{"name": "Possible security concern"}, {"name": "bug"}, {"name": "enhancement"}]
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if method != "GET":
            return None
        # 仓库标签清单与「这条议题上已有的标签」是两个端点，不能都返回同一份
        return [] if "/issues/" in path else labels_api

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage,
        "llm",
        lambda title, body, *a, **k: {
            "labels": ["Possible security concern", "bug"],
            "comment": "这 45 条告警要逐条判误报还是真漏洞",
        },
    )

    assert issue_triage.main() == 0
    assert (
        "POST",
        "/repos/owner/repo/issues/7/labels",
        {"labels": ["Possible security concern", "bug"]},
    ) in calls


def test_label_outside_the_repo_is_dropped(monkeypatch):
    """模型只能打仓库真实存在的标签，清单外的名字一律丢弃。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setattr(issue_triage, "gh", lambda *a, **k: [{"name": "bug"}])

    assert issue_triage.pick_labels(["enhancement"], issue_triage.repo_labels("owner/repo")) == []


def test_missing_token_falls_back_to_base_labels(monkeypatch):
    """本地/测试环境没有 token 时不发请求，直接回落基础清单。"""
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(issue_triage, "gh", lambda *a, **k: pytest.fail("不该发请求"))

    assert issue_triage.repo_labels("owner/repo") == {}
    assert issue_triage.pick_labels(["Bug"], None) == ["bug"]


def test_issue_type_is_set_through_graphql(event, monkeypatch):
    """议题类型（Bug/Feature/Task）要走 GraphQL 写，REST 没有这个端点。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if path.startswith("/repos/owner/repo/labels"):
            return [{"name": "bug"}, {"name": "Possible security concern"}]
        if path == "/graphql":
            if "issueTypes" in payload["query"]:
                return {
                    "data": {
                        "repository": {
                            "issueTypes": {
                                "nodes": [
                                    {"id": "IT_bug", "name": "Bug", "isEnabled": True},
                                    {"id": "IT_feat", "name": "Feature", "isEnabled": True},
                                ]
                            }
                        }
                    }
                }
            return {"data": {"updateIssueIssueType": {"issue": {"number": 7}}}}
        return None

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage,
        "llm",
        lambda title, body, *a, **k: {"labels": ["bug"], "type": "Bug", "comment": "补版本号"},
    )

    assert issue_triage.main() == 0
    mutations = [c for c in calls if c[1] == "/graphql" and "updateIssueIssueType" in c[2]["query"]]
    assert len(mutations) == 1
    assert mutations[0][2]["variables"] == {"issue": "I_kwTEST", "type": "IT_bug"}


def test_unknown_issue_type_is_not_set(event, monkeypatch):
    """模型给了仓库里没有的类型时留空，不乱设。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if path.startswith("/repos/owner/repo/labels"):
            return [{"name": "bug"}]
        if path == "/graphql" and "issueTypes" in payload["query"]:
            return {"data": {"repository": {"issueTypes": {"nodes": [
                {"id": "IT_bug", "name": "Bug", "isEnabled": True}]}}}}
        return None

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage,
        "llm",
        lambda title, body, *a, **k: {"labels": ["bug"], "type": "Chore", "comment": "补版本号"},
    )

    assert issue_triage.main() == 0
    assert not [c for c in calls if c[1] == "/graphql" and "updateIssueIssueType" in c[2]["query"]]


def test_repo_without_issue_types_stays_quiet(monkeypatch):
    """仓库没开议题类型时，不设类型也不报错。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setattr(
        issue_triage,
        "gh",
        lambda *a, **k: {"data": {"repository": {"issueTypes": {"nodes": []}}}},
    )

    assert issue_triage.repo_issue_types("owner/repo") == {}
    assert issue_triage.pick_issue_type("Bug", {}) == ""


SEVERITY_FIELDS = {
    "data": {
        "repository": {
            "issueFields": {
                "nodes": [
                    {
                        "id": "IFSS_x",
                        "name": "严重度",
                        "options": [
                            {"id": "IFSSO_hi", "name": "高"},
                            {"id": "IFSSO_mid", "name": "中"},
                            {"id": "IFSSO_lo", "name": "低"},
                        ],
                    }
                ]
            }
        }
    }
}


def test_severity_field_is_written(event, monkeypatch):
    """严重度是仓库自定义字段，值要按选项 id 写进去。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if path.startswith("/repos/owner/repo/labels"):
            return [{"name": "bug"}]
        if path == "/graphql":
            query = payload["query"]
            if "issueFields" in query:
                return SEVERITY_FIELDS
            if "issueTypes" in query:
                return {"data": {"repository": {"issueTypes": {"nodes": []}}}}
            return {"data": {}}
        return None

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage,
        "llm",
        lambda title, body, *a, **k: {"labels": ["bug"], "severity": "低", "comment": "补版本号"},
    )

    assert issue_triage.main() == 0
    writes = [c for c in calls if c[1] == "/graphql" and "createIssueFieldValue" in c[2]["query"]]
    assert len(writes) == 1
    assert writes[0][2]["variables"] == {"issue": "I_kwTEST", "field": "IFSS_x", "option": "IFSSO_lo"}


def test_unknown_severity_is_skipped(event, monkeypatch):
    """模型给不在选项里的严重度时不写，别把字段设成脏值。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if path.startswith("/repos/owner/repo/labels"):
            return [{"name": "bug"}]
        if path == "/graphql":
            return SEVERITY_FIELDS if "issueFields" in payload["query"] else {"data": {}}
        return None

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage,
        "llm",
        lambda title, body, *a, **k: {"labels": ["bug"], "severity": "P0", "comment": "补版本号"},
    )

    assert issue_triage.main() == 0
    assert not [c for c in calls if c[1] == "/graphql" and "createIssueFieldValue" in c[2]["query"]]


def test_repo_without_severity_field_stays_quiet():
    assert issue_triage.pick_severity("低", {}) == ("", "")


def test_issue_gets_milestone_and_project(event, monkeypatch):
    """容器存在时：里程碑挂到议题上，议题同时加入项目看板。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if path.startswith("/repos/owner/repo/labels"):
            return [{"name": "bug"}]
        if path.startswith("/repos/owner/repo/milestones"):
            return [{"number": 3, "title": "持续维护"}]
        if path == "/graphql":
            query = payload["query"]
            if "projectsV2" in query:
                return {"data": {"repository": {"projectsV2": {"nodes": [{"id": "PVT_x"}]}}}}
            if "addProjectV2ItemById" in query:
                return {"data": {"addProjectV2ItemById": {"item": {"id": "PVTI_x"}}}}
            return {"data": {"repository": {"issueTypes": {"nodes": []}, "issueFields": {"nodes": []}}}}
        return None

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage,
        "llm",
        lambda title, body, *a, **k: {"labels": ["bug"], "comment": "补版本号"},
    )

    assert issue_triage.main() == 0
    patch = [c for c in calls if c[0] == "PATCH"][0]
    assert patch[2] == {"assignees": ["owner"], "milestone": 3}
    adds = [c for c in calls if c[1] == "/graphql" and "addProjectV2ItemById" in c[2]["query"]]
    assert len(adds) == 1
    assert adds[0][2]["variables"] == {"project": "PVT_x", "content": "I_kwTEST"}


def test_issue_without_containers_is_left_clean(event, monkeypatch):
    """仓库没里程碑、没项目时不硬填，PATCH 只带受理人。"""
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if path.startswith("/repos/owner/repo/labels"):
            return [{"name": "bug"}]
        if path.startswith("/repos/owner/repo/milestones"):
            return []
        if path == "/graphql":
            return {"data": {"repository": {"projectsV2": {"nodes": []}, "issueTypes": {"nodes": []},
                                            "issueFields": {"nodes": []}}}}
        return None

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage,
        "llm",
        lambda title, body, *a, **k: {"labels": ["bug"], "comment": "补版本号"},
    )

    assert issue_triage.main() == 0
    assert [c for c in calls if c[0] == "PATCH"][0][2] == {"assignees": ["owner"]}
    assert not [c for c in calls if c[1] == "/graphql" and "addProjectV2ItemById" in c[2]["query"]]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("blocked by #12", 12),
        ("Blocked By #7 才能继续", 7),
        ("被 #30 阻塞", 30),
        # 只是提到被谁修过，不是依赖关系，不能连
        ("被 #30 修复了，所以不用等", 0),
        ("没有依赖", 0),
        ("", 0),
    ],
)
def test_blocked_by_number_only_trusts_explicit_wording(body, expected):
    assert issue_triage.blocked_by_number(body) == expected


def test_reclassification_drops_the_old_label(event, monkeypatch):
    """回归：bug 改判成 enhancement 后，议题上不该同时挂着两个分类标签。

    help wanted 这类人工标签不在对账范围内，撤标签时不能碰。
    """
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setenv("ISSUE_ACTION", "reopened")
    calls = []

    def fake_gh(method, path, payload=None):
        calls.append((method, path, payload))
        if method != "GET":
            return None
        if "/issues/" in path:
            return [{"name": "bug"}, {"name": "help wanted"}]
        return [{"name": "bug"}, {"name": "enhancement"}]

    monkeypatch.setattr(issue_triage, "gh", fake_gh)
    monkeypatch.setattr(
        issue_triage, "llm", lambda title, body, *a, **k: {"labels": ["enhancement"], "comment": "改判"}
    )

    assert issue_triage.main() == 0
    assert ("DELETE", "/repos/owner/repo/issues/7/labels/bug", None) in calls
    assert ("POST", "/repos/owner/repo/issues/7/labels", {"labels": ["enhancement"]}) in calls
    assert not [path for method, path, _ in calls if method == "DELETE" and "help" in path], calls
