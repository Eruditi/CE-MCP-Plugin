"""`.github/scripts/pr_metadata.py` 里议题关联规则的回归测试。

「开发」栏只能靠 PR 正文里的 closing 关键字建立，编号认错就会挂到别的议题上，
所以这里把解析规则锁死。
"""

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / ".github" / "scripts" / "pr_metadata.py"


def _load():
    spec = importlib.util.spec_from_file_location("pr_metadata", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pr_metadata = _load()


def test_branch_name_wins_over_title():
    assert pr_metadata.referenced_issue({"head": {"ref": "fix/issue-42"}, "title": "修 #9"}) == 42


def test_title_used_when_branch_has_no_number():
    assert pr_metadata.referenced_issue({"head": {"ref": "feature/login"}, "title": "修 #9"}) == 9


def test_no_number_means_no_link():
    assert pr_metadata.referenced_issue({"head": {"ref": "chore/x"}, "title": "整理"}) == 0


def test_only_github_closing_keywords_count():
    assert pr_metadata.closing_issues("Fixes #3\ncloses #4") == {3, 4}
    assert pr_metadata.closing_issues("see #5 for context") == set()
