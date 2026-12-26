"""tools/stack_order.py and the workflow step that runs it, on repositories built here.

The repository has a stack of three pull requests (``a``, then ``b`` on it, then
``c`` on that), one more commit on ``a`` (``a2``, the lower one after a push),
one unrelated pull request, one whose commit has reached ``main`` by a merge
commit, and two built on that merged commit. The last tests run the workflow's
own shell block in a clone laid out as actions/checkout leaves it on a runner,
fetching from a bare copy of the repository laid out as GitHub keeps one, with
``gh`` replaced by a script that serves the list of pull requests as the API
does.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "stack_order.py"
WORKFLOW = ROOT / ".github" / "workflows" / "stack-order.yml"
spec = importlib.util.spec_from_file_location("stack_order", TOOL)
assert spec is not None and spec.loader is not None
stack_order = importlib.util.module_from_spec(spec)
sys.modules["stack_order"] = stack_order
spec.loader.exec_module(stack_order)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

IDENTITY = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
SEE = ' See CONTRIBUTING.md, "Pull requests that build on one another".'
SHARES = (
    ", still open, without carrying its head commit, and the check takes the lower number to be "
    "below."
)
UP_TO_DATE = (
    " To bring it up to date, rebase it on the head commit of the one below, or on the base "
    "branch if both were built on a pull request that has since merged." + SEE
)
DRAFT = " It is a draft, which cannot be merged, so nothing is stopped."


def _shares(number: int, lower: int, *, draft: bool = False, lower_draft: bool = False) -> str:
    """The line for *number* when it shares commits with *lower* alone."""
    merge = f"Mark #{lower} ready and merge it first" if lower_draft else f"Merge #{lower} first"
    if draft:
        return f"#{number} shares commits with #{lower}{SHARES}{DRAFT} {merge}."
    return (f"#{number} shares commits with #{lower}{SHARES} {merge}, or make "
            f"#{number} a draft until then.{UP_TO_DATE}")


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *IDENTITY, *args], capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def _commit(repo: Path, name: str) -> str:
    (repo / f"{name}.txt").write_text(name, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", name)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> dict:
    path = tmp_path_factory.mktemp("stack")
    _git(path, "init", "-q", "-b", "main")
    shas: dict = {"path": path, "root": _commit(path, "root")}
    for name in ("a", "b", "c"):
        _git(path, "checkout", "-q", "-b", f"stack-{name}")
        shas[name] = _commit(path, name)
    _git(path, "checkout", "-q", "-b", "stack-a-again", shas["a"])
    shas["a2"] = _commit(path, "a2")
    _git(path, "checkout", "-q", "-b", "unrelated", shas["root"])
    shas["d"] = _commit(path, "d")
    _git(path, "checkout", "-q", "-b", "landed", shas["root"])
    shas["e"] = _commit(path, "e")
    _git(path, "checkout", "-q", "main")
    _git(path, "merge", "-q", "--no-ff", "--no-edit", shas["e"])
    shas["main"] = _git(path, "rev-parse", "HEAD")
    for branch, name in (("on-landed", "f"), ("on-landed-too", "g")):
        _git(path, "checkout", "-q", "-b", branch, shas["e"])
        shas[name] = _commit(path, name)
    return shas


def _pull(number: int, sha: str, *, base: str = "main", draft: bool = False) -> dict:
    return {"number": number, "head": {"sha": sha}, "base": {"ref": base}, "draft": draft}


def _run(repo: dict, pulls: object, tmp_path: Path, *extra: str, bases: dict | None = None):
    """The tool's exit code and what it printed, for *pulls* written as its list."""
    listed = tmp_path / "pulls.json"
    listed.write_text(json.dumps(pulls), encoding="utf-8")
    argv = ["--repo", str(repo["path"]), "--pulls", str(listed), *extra]
    for branch, sha in ({"main": repo["main"]} if bases is None else bases).items():
        argv += ["--base", f"{branch}={sha}"]
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        code = stack_order.main(argv)
    return code, printed.getvalue()


def test_the_top_of_a_stack_names_the_ones_under_it_lowest_first(
    repo: dict, tmp_path: Path
) -> None:
    # The numbers are not in the order of the stack: the lowest was opened last.
    pulls = [_pull(5, repo["c"]), _pull(9, repo["a"]), _pull(2, repo["b"])]
    bases = {"main": repo["main"]}
    assert stack_order.below(repo["path"], pulls, bases) == {9: [], 2: [9], 5: [9, 2]}
    assert stack_order.below(repo["path"], pulls, bases, only=5) == {5: [9, 2]}
    assert stack_order.beside(repo["path"], pulls, bases) == {9: [], 2: [], 5: []}
    assert _run(repo, pulls, tmp_path, "--only", "5") == (
        1,
        "#5 carries the commits of #9, #2, still open. Merging it now would land those 2 pull "
        "requests with it. Merge #9 first, or make #5 a draft until then." + SEE + "\n",
    )


def test_the_bottom_of_a_stack_and_an_unrelated_pull_request_pass(
    repo: dict, tmp_path: Path
) -> None:
    pulls = [_pull(1, repo["a"]), _pull(2, repo["b"]), _pull(3, repo["c"]), _pull(4, repo["d"])]
    for number in (1, 4):
        assert _run(repo, pulls, tmp_path, "--only", str(number)) == (
            0,
            f"#{number} is above no open pull request.\n",
        )


def test_one_step_up_names_the_single_pull_request_under_it(repo: dict, tmp_path: Path) -> None:
    code, out = _run(repo, [_pull(1, repo["a"]), _pull(2, repo["b"])], tmp_path, "--only", "2")
    assert code == 1
    assert out == (
        "#2 carries the commits of #1, still open. Merging it now would land that pull "
        "request with it. Merge #1 first, or make #2 a draft until then." + SEE + "\n"
    )


def test_a_draft_passes_and_says_what_it_carries(repo: dict, tmp_path: Path) -> None:
    pulls = [_pull(1, repo["a"]), _pull(2, repo["b"], draft=True)]
    assert _run(repo, pulls, tmp_path, "--only", "2") == (
        0,
        "#2 carries the commits of #1, still open." + DRAFT + " Merge #1 first.\n",
    )
    # Marked ready, the same pull request fails.
    ready = [_pull(1, repo["a"]), _pull(2, repo["b"])]
    assert _run(repo, ready, tmp_path, "--only", "2")[0] == 1


def test_a_draft_below_still_counts_as_open(repo: dict, tmp_path: Path) -> None:
    # Merging #2 would land the draft's commits, whatever state its page is in.
    pulls = [_pull(1, repo["a"], draft=True), _pull(2, repo["b"])]
    code, out = _run(repo, pulls, tmp_path, "--only", "2")
    assert code == 1 and out.startswith("#2 carries the commits of #1, still open. Merging it")


def test_a_draft_to_merge_first_is_to_be_marked_ready_first(repo: dict, tmp_path: Path) -> None:
    # A draft cannot be merged, so the line asks for it to be marked ready first.
    pulls = [_pull(1, repo["a"], draft=True), _pull(2, repo["b"]), _pull(3, repo["c"], draft=True)]
    code, out = _run(repo, pulls, tmp_path, "--only", "2")
    assert code == 1 and "Mark #1 ready and merge it first, or make #2 a draft until then." in out
    code, out = _run(repo, pulls, tmp_path, "--only", "3")
    assert code == 0 and out.endswith(f"{DRAFT} Mark #1 ready and merge it first.\n")
    # Once it is ready, the line says only to merge it first.
    pulls[0]["draft"] = False
    code, out = _run(repo, pulls, tmp_path, "--only", "2")
    assert code == 1 and "Merge #1 first, or make #2 a draft until then." in out
    assert "Mark #1 ready" not in out


def test_a_push_to_the_lower_one_does_not_clear_the_upper_one(
    repo: dict, tmp_path: Path
) -> None:
    # #1 had `a` when #2 was built on it, and has had one more commit since.
    # #2 no longer carries #1's head and still carries `a`.
    pulls = [_pull(1, repo["a2"]), _pull(2, repo["b"])]
    bases = {"main": repo["main"]}
    assert stack_order.below(repo["path"], pulls, bases) == {1: [], 2: []}
    assert stack_order.beside(repo["path"], pulls, bases) == {1: [], 2: [1]}
    assert _run(repo, pulls, tmp_path, "--only", "2") == (1, _shares(2, 1) + "\n")
    # The lower number is taken to be below, so #1 is not held by #2.
    assert _run(repo, pulls, tmp_path, "--only", "1") == (0, "#1 is above no open pull request.\n")
    # #3 is above #2 and shares `a` with #1. #2 is above #1 by the second rule, so
    # the one to merge first is #1, not #2.
    pulls.append(_pull(3, repo["c"]))
    assert stack_order.first(repo["path"], pulls, [1, 2]) == 1
    assert _run(repo, pulls, tmp_path, "--only", "3", "--annotate") == (
        1,
        "::error::#3 carries the commits of #2, still open. Merging it now would land that pull "
        "request with it. It also shares commits with #1" + SHARES + " Merge #1 first, or make #3 "
        "a draft until then." + UP_TO_DATE + "\n",
    )


def test_an_amended_or_rebased_lower_one_still_holds_the_one_above(tmp_path: Path) -> None:
    # #1 had `a` when #2 was built on it. Then #1 was amended, or rebased on a
    # main that moved: #2 carries none of #1's commits, only a copy of one, which
    # keeps its author, author date and subject.
    path = tmp_path / "rewritten"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    _git(path, "checkout", "-q", "-b", "one")
    a = _commit(path, "a")
    _git(path, "checkout", "-q", "-b", "two")
    b = _commit(path, "b")
    _git(path, "checkout", "-q", "one")
    (path / "a.txt").write_text("a, after review", encoding="utf-8")
    _git(path, "commit", "-q", "-a", "--amend", "--no-edit")
    amended = _git(path, "rev-parse", "HEAD")
    _git(path, "checkout", "-q", "main")
    moved = _commit(path, "main moved")
    _git(path, "checkout", "-q", "-b", "one-rebased", a)
    _git(path, "rebase", "-q", "main")
    rebased = _git(path, "rev-parse", "HEAD")
    for lower, base in ((amended, root), (rebased, moved)):
        pulls = [_pull(1, lower), _pull(2, b)]
        assert not _carries(path, lower, a)
        assert stack_order.below(path, pulls, {"main": base}) == {1: [], 2: []}
        assert stack_order.beside(path, pulls, {"main": base}) == {1: [], 2: [1]}
    # A copy whose author date was reset is a new commit to the tool: the miss
    # the description names.
    _git(path, "checkout", "-q", "one")
    _git(path, "commit", "-q", "--amend", "--no-edit", "--date=2001-01-01T00:00:00Z")
    reset = _git(path, "rev-parse", "HEAD")
    pulls = [_pull(1, reset), _pull(2, b)]
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: []}
    # So is one amended with a new subject.
    when = _git(path, "log", "-1", "--format=%aI", a)
    _git(path, "commit", "-q", "--amend", "-m", "a, reworded", f"--date={when}")
    reworded = _git(path, "rev-parse", "HEAD")
    pulls = [_pull(1, reworded), _pull(2, b)]
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: []}
    # And so is one amended with another author's email, its date and subject kept.
    _git(path, "checkout", "-q", "-B", "one-other-author", a)
    _git(path, "commit", "-q", "--amend", "--no-edit", "--author=O <other@example.invalid>",
         f"--date={when}")
    other_author = _git(path, "rev-parse", "HEAD")
    assert _git(path, "log", "-1", "--format=%at %s", other_author) == _git(
        path, "log", "-1", "--format=%at %s", a)
    pulls = [_pull(1, other_author), _pull(2, b)]
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: []}
    # Two commits by one author at the same second are two commits when their
    # subjects differ.
    for branch in ("x", "y"):
        _git(path, "checkout", "-q", "-b", branch, root)
        (path / f"{branch}.txt").write_text(branch, encoding="utf-8")
        _git(path, "add", "-A")
        _git(path, "commit", "-q", "-m", branch, "--date=2002-02-02T00:00:00Z")
    pulls = [_pull(3, _git(path, "rev-parse", "x")), _pull(4, _git(path, "rev-parse", "y"))]
    assert stack_order.beside(path, pulls, {"main": root}) == {3: [], 4: []}


def test_a_copy_the_base_branch_has_is_not_shared(tmp_path: Path) -> None:
    # Two unrelated pull requests each cherry-pick a commit that main has, and two
    # built on a third that was rebase-merged carry its old commits, of which main
    # has copies. Neither pair is a stack.
    path = tmp_path / "landed"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    for branch in ("x", "y", "one"):
        _git(path, "checkout", "-q", "-b", branch, root)
        _commit(path, branch)
    a = _git(path, "rev-parse", "one")
    for branch in ("two", "three"):
        _git(path, "checkout", "-q", "-b", branch, a)
        _commit(path, branch + " on one")
    _git(path, "checkout", "-q", "main")
    m = _commit(path, "m")
    for branch in ("x", "y"):
        _git(path, "checkout", "-q", branch)
        _git(path, "cherry-pick", m)
    # A rebase merge of #1 puts a copy of `one` on main.
    _git(path, "checkout", "-q", "main")
    _git(path, "cherry-pick", a)
    main = _git(path, "rev-parse", "HEAD")
    names = ((4, "x"), (5, "y"), (2, "two"), (3, "three"))
    tips = {n: _git(path, "rev-parse", b) for n, b in names}
    pulls = [_pull(n, sha) for n, sha in tips.items()]
    assert stack_order.beside(path, pulls, {"main": main}) == {4: [], 5: [], 2: [], 3: []}
    # Before main had those copies, both pairs share a commit main lacks.
    assert stack_order.beside(path, pulls, {"main": root}) == {4: [], 5: [4], 2: [], 3: [2]}
    # Either of the two may have merged main since, or both, and has the copy itself.
    for merged in ("two", "three", "both"):
        for branch in ("two", "three") if merged == "both" else (merged,):
            _git(path, "checkout", "-q", "-B", f"{branch}-merged-{merged}", branch)
            _git(path, "merge", "-q", "--no-edit", "main")
        both = {n: _git(path, "rev-parse", f"{b}-merged-{merged}" if merged in (b, "both") else b)
                for n, b in ((2, "two"), (3, "three"))}
        pulls = [_pull(n, sha) for n, sha in both.items()]
        assert stack_order.beside(path, pulls, {"main": main}) == {2: [], 3: []}


def test_the_rebase_the_section_gives_puts_the_ones_above_back_on_top(
    repo: dict, tmp_path: Path
) -> None:
    # Step 2 of CONTRIBUTING.md, after one more commit on the lowest of three:
    # `git rebase --onto LOWER_BRANCH LOWER_HEAD` on the second, then the third.
    work = tmp_path / "work"
    subprocess.run(["git", "clone", "-q", str(repo["path"]), str(work)], check=True)
    _git(work, "checkout", "-q", "-b", "two", repo["b"])
    _git(work, "rebase", "-q", "--onto", repo["a2"], repo["a"])
    two = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-q", "-b", "three", repo["c"])
    _git(work, "rebase", "-q", "--onto", "two", repo["b"])
    three = _git(work, "rev-parse", "HEAD")
    pulls = [_pull(1, repo["a2"]), _pull(2, two), _pull(3, three)]
    bases = {"main": repo["main"]}
    assert stack_order.below(work, pulls, bases) == {1: [], 2: [1], 3: [1, 2]}
    assert stack_order.beside(work, pulls, bases) == {1: [], 2: [], 3: []}
    # The two above keep their own commits, one each, and nothing twice.
    assert _git(work, "rev-list", "--count", f"{repo['a2']}..{three}") == "2"


def test_two_built_on_one_that_has_merged_share_its_old_commits(tmp_path: Path) -> None:
    # #2 and #3 were each built on #1's `a`. #1 was squash-merged, so main has
    # its change as a new commit, and the two still carry `a`.
    path = tmp_path / "fan-out"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    _commit(path, "root")
    _git(path, "checkout", "-q", "-b", "one")
    a = _commit(path, "a")
    _git(path, "checkout", "-q", "-b", "two")
    y = _commit(path, "y")
    _git(path, "checkout", "-q", "-b", "three", a)
    z = _commit(path, "z")
    _git(path, "checkout", "-q", "main")
    _git(path, "merge", "-q", "--squash", "one")
    _git(path, "commit", "-q", "-m", "one, squashed")
    main = _git(path, "rev-parse", "HEAD")
    pulls = [_pull(2, y), _pull(3, z)]
    assert stack_order.beside(path, pulls, {"main": main}) == {2: [], 3: [2]}
    # Step 3 of CONTRIBUTING.md, `git rebase --onto origin/main LOWER_HEAD`, on each.
    rebased = []
    for branch in ("two", "three"):
        _git(path, "checkout", "-q", branch)
        _git(path, "rebase", "-q", "--onto", "main", a)
        rebased.append(_pull(len(rebased) + 2, _git(path, "rev-parse", "HEAD")))
    assert stack_order.beside(path, rebased, {"main": main}) == {2: [], 3: []}


def test_under_the_second_rule_a_draft_above_passes_and_a_draft_below_counts(
    repo: dict, tmp_path: Path
) -> None:
    # The one above kept as a draft, as CONTRIBUTING.md asks: both pass.
    pulls = [_pull(1, repo["a2"]), _pull(2, repo["b"], draft=True)]
    assert _run(repo, pulls, tmp_path, "--only", "1") == (0, "#1 is above no open pull request.\n")
    assert _run(repo, pulls, tmp_path, "--only", "2") == (0, _shares(2, 1, draft=True) + "\n")
    # Merging #2 would land commits of the draft below it, as under the first rule, and
    # the draft has to be marked ready before it can be merged first.
    pulls = [_pull(1, repo["a2"], draft=True), _pull(2, repo["b"])]
    assert _run(repo, pulls, tmp_path, "--only", "2") == (1, _shares(2, 1, lower_draft=True) + "\n")


def test_the_lower_number_is_taken_to_be_below(repo: dict, tmp_path: Path) -> None:
    # The miss the description names: a stack whose lower one has the higher
    # number, after a push to it. #9 is the lower one here and fails; #2, above
    # it, passes.
    pulls = [_pull(9, repo["a2"]), _pull(2, repo["b"])]
    assert _run(repo, pulls, tmp_path, "--only", "2") == (0, "#2 is above no open pull request.\n")
    assert _run(repo, pulls, tmp_path, "--only", "9") == (1, _shares(9, 2) + "\n")


def test_commits_shared_in_the_base_branch_do_not_count(repo: dict, tmp_path: Path) -> None:
    # `f` and `g` were both built on `e`, which is in main.
    pulls = [_pull(6, repo["f"]), _pull(7, repo["g"])]
    assert stack_order.beside(repo["path"], pulls, {"main": repo["main"]}) == {6: [], 7: []}
    assert _run(repo, pulls, tmp_path, "--only", "7") == (0, "#7 is above no open pull request.\n")
    # Given the base branch as it was before `e` merged, they share it.
    assert stack_order.beside(repo["path"], pulls, {"main": repo["root"]}) == {6: [], 7: [6]}
    # The unrelated one shares only `root` with each.
    pulls.append(_pull(4, repo["d"]))
    assert stack_order.beside(repo["path"], pulls, {"main": repo["root"]})[4] == []


def test_shared_commits_are_looked_for_past_every_merge_base(tmp_path: Path) -> None:
    # A criss-cross: `x` merges `q` into `p` and `y` merges `p` into `q`, so the
    # two have two merge bases. Whichever of them main has, they share the other.
    path = tmp_path / "criss-cross"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    _git(path, "checkout", "-q", "-b", "p", root)
    p = _commit(path, "p")
    _git(path, "checkout", "-q", "-b", "q", root)
    q = _commit(path, "q")
    _git(path, "checkout", "-q", "-b", "x", p)
    _git(path, "merge", "-q", "--no-ff", "--no-edit", q)
    _git(path, "checkout", "-q", "-b", "y", q)
    _git(path, "merge", "-q", "--no-ff", "--no-edit", p)
    pulls = [_pull(1, _git(path, "rev-parse", "x")), _pull(2, _git(path, "rev-parse", "y"))]
    assert sorted(_git(path, "merge-base", "--all", "x", "y").split()) == sorted([p, q])
    for landed in (p, q):
        _git(path, "checkout", "-q", "-B", "main", root)
        _git(path, "merge", "-q", "--no-ff", "--no-edit", landed)
        main = _git(path, "rev-parse", "HEAD")
        assert stack_order.beside(path, pulls, {"main": main}) == {1: [], 2: [1]}
    # With both in main, nothing is shared beyond it.
    _git(path, "merge", "-q", "--no-ff", "--no-edit", p if landed == q else q)
    main = _git(path, "rev-parse", "HEAD")
    assert stack_order.beside(path, pulls, {"main": main}) == {1: [], 2: []}


def test_once_the_lower_one_is_in_the_base_branch_nothing_is_above_it(
    repo: dict, tmp_path: Path
) -> None:
    # `e` reached main by a merge commit, so `f`, built on it, is above nothing,
    # even while the page of `e` is still listed as open.
    pulls = [_pull(5, repo["e"]), _pull(6, repo["f"])]
    assert _run(repo, pulls, tmp_path, "--only", "6") == (0, "#6 is above no open pull request.\n")
    # Given the base branch as it was before that merge, `f` is above `e`.
    assert _run(repo, pulls, tmp_path, "--only", "6", bases={"main": repo["root"]})[0] == 1


def test_a_base_branch_may_have_an_equals_sign_in_its_name(repo: dict, tmp_path: Path) -> None:
    pulls = [_pull(1, repo["a"], base="a=b"), _pull(2, repo["b"], base="a=b")]
    code, out = _run(repo, pulls, tmp_path, "--only", "2", bases={"a=b": repo["main"]})
    assert code == 1 and out.startswith("#2 carries the commits of #1, still open."), out


def test_a_pull_request_that_has_closed_is_not_one_to_wait_for(repo: dict, tmp_path: Path) -> None:
    # A squash leaves the lower head out of the base branch. What clears the
    # upper pull request is that the lower one is closed, so it is not listed.
    assert _run(repo, [_pull(1, repo["a"]), _pull(2, repo["b"])], tmp_path, "--only", "2")[0] == 1
    assert _run(repo, [_pull(2, repo["b"])], tmp_path, "--only", "2")[0] == 0
    closed = {**_pull(1, repo["a"]), "state": "closed"}
    assert _run(repo, [closed, _pull(2, repo["b"])], tmp_path, "--only", "2")[0] == 0
    closed = {**_pull(1, repo["a2"]), "state": "closed"}
    assert _run(repo, [closed, _pull(2, repo["b"])], tmp_path, "--only", "2")[0] == 0
    # A row whose state is null is read as one with no state, which is open.
    unknown = {**_pull(1, repo["a"]), "state": None}
    assert _run(repo, [unknown, _pull(2, repo["b"])], tmp_path, "--only", "2")[0] == 1


def test_two_pull_requests_with_one_head_are_not_above_each_other(
    repo: dict, tmp_path: Path
) -> None:
    pulls = [_pull(3, repo["c"]), _pull(7, repo["c"])]
    assert stack_order.below(repo["path"], pulls, {"main": repo["main"]}) == {3: [], 7: []}
    assert stack_order.beside(repo["path"], pulls, {"main": repo["main"]}) == {3: [], 7: []}
    assert _run(repo, pulls, tmp_path, "--only", "7")[0] == 0
    # Both are still above the one they carry.
    pulls.append(_pull(1, repo["a"]))
    assert stack_order.below(repo["path"], pulls, {"main": repo["main"]}) == {1: [], 3: [1], 7: [1]}


def test_a_pull_request_against_another_base_branch_is_not_compared(
    repo: dict, tmp_path: Path
) -> None:
    bases = {"main": repo["main"], "part-one": repo["a"]}
    # #2 is opened against #1's own branch: merging it does not reach main.
    pulls = [_pull(1, repo["a"]), _pull(2, repo["b"], base="part-one")]
    assert stack_order.below(repo["path"], pulls, bases) == {1: [], 2: []}
    assert _run(repo, pulls, tmp_path, "--only", "2", bases=bases)[0] == 0
    assert _run(repo, pulls, tmp_path, bases=bases)[0] == 0
    # The other way round, the one against main carries the head of one against
    # another branch.
    pulls = [_pull(1, repo["a"], base="part-one"), _pull(2, repo["b"])]
    assert stack_order.below(repo["path"], pulls, bases) == {1: [], 2: []}
    # Against one base branch the same two are a stack.
    pulls = [_pull(1, repo["a"]), _pull(2, repo["b"])]
    assert stack_order.below(repo["path"], pulls, bases) == {1: [], 2: [1]}
    # Nor are shared commits compared across base branches, even ones that
    # neither base branch has: `a`, here, against main and a branch at `root`.
    bases = {"main": repo["main"], "part-two": repo["root"]}
    pulls = [_pull(1, repo["a2"]), _pull(2, repo["b"], base="part-two")]
    assert stack_order.beside(repo["path"], pulls, bases) == {1: [], 2: []}
    pulls = [_pull(1, repo["a2"]), _pull(2, repo["b"])]
    assert stack_order.beside(repo["path"], pulls, bases) == {1: [], 2: [1]}


def test_without_only_every_pull_request_is_reported_and_one_failure_fails(
    repo: dict, tmp_path: Path
) -> None:
    pulls = [
        _pull(1, repo["a"]),
        _pull(2, repo["b"], draft=True),
        _pull(3, repo["c"]),
        _pull(4, repo["d"]),
    ]
    code, out = _run(repo, pulls, tmp_path)
    assert code == 1
    assert out.splitlines() == [
        "#1 is above no open pull request.",
        "#2 carries the commits of #1, still open." + DRAFT + " Merge #1 first.",
        "#3 carries the commits of #1, #2, still open. Merging it now would land those 2 pull "
        "requests with it. Merge #1 first, or make #3 a draft until then." + SEE,
        "#4 is above no open pull request.",
        "4 open pull request(s) read, 1 not a draft and above another open one or sharing "
        "commits with one.",
    ]
    code, out = _run(repo, [_pull(1, repo["a"]), _pull(4, repo["d"])], tmp_path)
    assert code == 0
    assert out.endswith(
        "2 open pull request(s) read, 0 not a draft and above another open one or sharing "
        "commits with one.\n"
    )


def test_annotate_marks_only_a_failing_line(repo: dict, tmp_path: Path) -> None:
    pulls = [_pull(1, repo["a"]), _pull(2, repo["b"])]
    out = _run(repo, pulls, tmp_path, "--only", "2", "--annotate")[1]
    assert out.startswith("::error::#2 carries")
    assert _run(repo, pulls, tmp_path, "--only", "1", "--annotate") == (
        0,
        "#1 is above no open pull request.\n",
    )
    draft = [_pull(1, repo["a"]), _pull(2, repo["b"], draft=True)]
    assert _run(repo, draft, tmp_path, "--only", "2", "--annotate")[1].startswith("#2 carries")


def test_the_event_says_whether_a_draft_is_still_one(repo: dict, tmp_path: Path) -> None:
    # The list can lag behind the event that marked a draft ready.
    lagging = [_pull(1, repo["a"]), _pull(2, repo["b"], draft=True)]
    assert _run(repo, lagging, tmp_path, "--only", "2", "--event-draft", "false")[0] == 1
    assert _run(repo, lagging, tmp_path, "--only", "2", "--event-draft", "true")[0] == 0
    # A re-run of an older event that said draft: the list says it is ready now.
    ready = [_pull(1, repo["a"]), _pull(2, repo["b"])]
    assert _run(repo, ready, tmp_path, "--only", "2", "--event-draft", "true")[0] == 1


def test_the_event_gives_the_head_commit_of_the_one_asked_about(repo: dict, tmp_path: Path) -> None:
    # The list still has #2 at `d`, from before a push that put it on `b`.
    lagging = [_pull(1, repo["a"]), _pull(2, repo["d"])]
    assert _run(repo, lagging, tmp_path, "--only", "2")[0] == 0
    assert _run(repo, lagging, tmp_path, "--only", "2", "--event-head", repo["b"])[0] == 1


def test_six_in_a_row_as_they_were_sent(tmp_path: Path) -> None:
    path = tmp_path / "six"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    main = _commit(path, "root")
    _git(path, "checkout", "-q", "-b", "work")
    numbers = [703, 704, 705, 706, 707, 708]
    pulls = [_pull(number, _commit(path, str(number))) for number in numbers]
    stacks = stack_order.below(path, pulls, {"main": main})
    assert stacks == {number: numbers[:index] for index, number in enumerate(numbers)}
    listed = tmp_path / "pulls.json"
    listed.write_text(json.dumps(pulls), encoding="utf-8")
    argv = ["--repo", str(path), "--pulls", str(listed), "--base", f"main={main}", "--only"]
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        assert stack_order.main([*argv, "703"]) == 0
        assert stack_order.main([*argv, "708"]) == 1
    assert printed.getvalue().splitlines()[1].startswith(
        "#708 carries the commits of #703, #704, #705, #706, #707, still open. Merging it now "
        "would land those 5 pull requests with it. Merge #703 first"
    )
    # A review fix pushed to #703 leaves #704 carrying #703's first commit only.
    _git(path, "checkout", "-q", "-b", "fix", pulls[0]["head"]["sha"])
    pulls[0] = _pull(703, _commit(path, "703-fix"))
    assert stack_order.below(path, pulls, {"main": main})[704] == []
    assert stack_order.beside(path, pulls, {"main": main}) == {
        703: [], 704: [703], 705: [703], 706: [703], 707: [703], 708: [703]
    }
    listed.write_text(json.dumps(pulls), encoding="utf-8")
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        assert stack_order.main([*argv, "703"]) == 0
        assert stack_order.main([*argv, "708"]) == 1
    lines = printed.getvalue().splitlines()
    assert lines[0] == "#703 is above no open pull request."
    assert lines[1].startswith(
        "#708 carries the commits of #704, #705, #706, #707, still open. Merging it now would "
        "land those 4 pull requests with it. It also shares commits with #703"
    )
    assert " Merge #703 first, or make #708 a draft until then." in lines[1]


ABSENT = "0" * 40


@pytest.mark.parametrize(
    ("pulls", "extra", "bases", "says"),
    [
        ([_pull(1, ABSENT)], ["--only", "1"], None, "the head commit of #1 is not in the clone"),
        # A head that is missing is an error even when it is not the one asked about.
        ("a-and-absent", ["--only", "1"], None, "the head commit of #2 is not in the clone"),
        ([], ["--only", "9"], None, "#9 is not in the list of open pull requests"),
        ([{"number": 1}], ["--only", "1"], None, "has no head.sha string: number 1"),
        # The list's fields are checked, not coerced: "false" is not a draft, and a number that is
        # a float, a string or true is not a pull request's number.
        ("draft-false-string", ["--only", "1"], None, "other than true, false or null: number 1"),
        ("number-infinity", ["--only", "1"], None, "has a number that is not an integer"),
        ("number-true", ["--only", "1"], None, "has a number that is not an integer"),
        ("number-string", ["--only", "1"], None, "has a number that is not an integer"),
        # A row below the one asked about is checked too: left out or read as closed, it would
        # pass the one above it.
        ("lower-state-OPEN", ["--only", "2"], None, "nor closed: number 1, state 'OPEN'"),
        ("lower-base-ref-null", ["--only", "2"], None, "has no base.ref string: number 1"),
        ("lower-head-sha-null", ["--only", "2"], None, "has no head.sha string: number 1"),
        ("lower-draft-one", ["--only", "2"], None, "other than true, false or null: number 1"),
        ("lower-base-ref-int", ["--only", "2"], None, "has no base.ref string: number 1"),
        ("lower-head-sha-name", ["--only", "2"], None, "not 40 hexadecimal digits: number 1"),
        ("lower-head-sha-revision", ["--only", "2"], None, "not 40 hexadecimal digits: number 1"),
        ("lower-head-sha-short", ["--only", "2"], None, "not 40 hexadecimal digits: number 1"),
        ("lower-head-sha-40-letters", ["--only", "2"], None, "not 40 hexadecimal digits: number 1"),
        ("lower-state-true", ["--only", "2"], None, "nor closed: number 1, state True"),
        # Every open row is checked, whatever its base branch.
        ("other-base-head-sha-name", ["--only", "2"], None, "not 40 hexadecimal digits: number 3"),
        ({"number": 1}, ["--only", "1"], None, "not a JSON list of objects"),
        ("a", ["--only", "1"], {}, "no commit given for the base branch main"),
        ("a", ["--only", "1", "--base", "main"], {}, "--base takes BRANCH=SHA"),
        ("a", ["--only", "1"], {"main": ABSENT}, "the commit given for main is not in the clone"),
        ("a", ["--event-draft", "false"], None, "--event-head and --event-draft are read only"),
        ("a", ["--event-head", "1" * 40], None, "--event-head and --event-draft are read only"),
    ],
)
def test_what_it_cannot_tell_is_an_error_and_not_a_pass(
    repo: dict, tmp_path: Path, pulls: object, extra: list[str], bases: dict | None, says: str
) -> None:
    if pulls == "a":
        pulls = [_pull(1, repo["a"])]
    elif pulls == "a-and-absent":
        pulls = [_pull(1, repo["a"]), _pull(2, ABSENT)]
    elif pulls == "draft-false-string":
        pulls = [{**_pull(1, repo["a"]), "draft": "false"}]
    elif isinstance(pulls, str) and pulls.startswith("number-"):
        number = {"number-infinity": float("inf"), "number-true": True, "number-string": "1"}[pulls]
        pulls = [{**_pull(1, repo["a"]), "number": number}]
    elif isinstance(pulls, str) and pulls.startswith("lower-"):
        lower = {
            "lower-state-OPEN": {"state": "OPEN"},
            "lower-base-ref-null": {"base": {"ref": None}},
            "lower-head-sha-null": {"head": {"sha": None}},
            "lower-draft-one": {"draft": 1},
            "lower-base-ref-int": {"base": {"ref": 7}},
            "lower-head-sha-name": {"head": {"sha": "main"}},
            "lower-head-sha-revision": {"head": {"sha": repo["b"] + "~1"}},
            "lower-head-sha-short": {"head": {"sha": repo["a"][:7]}},
            "lower-head-sha-40-letters": {"head": {"sha": "x" * 40}},
            "lower-state-true": {"state": True},
        }[pulls]
        pulls = [{**_pull(1, repo["a"]), **lower}, _pull(2, repo["b"])]
    elif pulls == "other-base-head-sha-name":
        other = {**_pull(3, repo["d"], base="other"), "head": {"sha": "main"}}
        pulls = [_pull(1, repo["a"]), _pull(2, repo["b"]), other]
    code, out = _run(repo, pulls, tmp_path, *extra, bases=bases)
    assert code == 2
    assert out.startswith("Stack order cannot tell: ") and says in out
    assert _run(repo, pulls, tmp_path, *extra, "--annotate", bases=bases)[1].startswith(
        "::error::Stack order cannot tell: "
    )


def test_a_null_or_absent_draft_is_read_as_not_a_draft(repo: dict, tmp_path: Path) -> None:
    # The API gives a draft as true or false. A row with null, or with none, is read as a pull
    # request that is not a draft, the stricter reading for the one asked about.
    for upper in ({**_pull(2, repo["b"]), "draft": None},
                  {k: v for k, v in _pull(2, repo["b"]).items() if k != "draft"}):
        code, out = _run(repo, [_pull(1, repo["a"]), upper], tmp_path, "--only", "2")
        assert code == 1 and "Merge #1 first, or make #2 a draft until then." in out
    lower = {**_pull(1, repo["a"]), "draft": None}
    code, out = _run(repo, [lower, _pull(2, repo["b"])], tmp_path, "--only", "2")
    assert code == 1 and "Merge #1 first" in out and "Mark #1 ready" not in out


@pytest.mark.parametrize("cut", ["replace-ref", "grafts-file"])
def test_a_history_cut_without_a_shallow_clone_is_read_whole(tmp_path: Path, cut: str) -> None:
    # A replace ref or a grafts file can stop the base branch's history as a shallow clone
    # does, and git does not call that shallow. Read with either, the commits main has below
    # its head would look like ones it lacks, and #2 would share them with #1.
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    _commit(path, "root")
    below = _commit(path, "below")
    heads = []
    for number in (1, 2):
        _git(path, "checkout", "-q", "-b", f"p{number}", below)
        heads.append(_commit(path, f"p{number}"))
    _git(path, "checkout", "-q", "main")
    top = _commit(path, "top")
    if cut == "replace-ref":
        _git(path, "replace", "--graft", top)
    else:
        (path / ".git" / "info").mkdir(exist_ok=True)
        (path / ".git" / "info" / "grafts").write_text(top + "\n", encoding="utf-8")
    if cut == "grafts-file" and _git(path, "rev-list", "--count", "main") != "1":
        pytest.skip("this git does not read a grafts file")
    assert _git(path, "rev-list", "--count", "main") == "1"
    assert _git(path, "rev-parse", "--is-shallow-repository") == "false"
    pulls = [_pull(1, heads[0]), _pull(2, heads[1])]
    code, out = _run({"path": path, "main": top}, pulls, tmp_path, "--only", "2")
    assert (code, out) == (0, "#2 is above no open pull request.\n")


@pytest.mark.parametrize("cut", ["replace-ref", "grafts-file"])
def test_a_history_cut_without_a_shallow_clone_does_not_mislead_the_first_rule(
    tmp_path: Path, cut: str
) -> None:
    # #1's head is on main below the cut. Read with the cut, main would lack it, and #2, built on
    # it, would be above an open pull request whose work has landed.
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    _commit(path, "root")
    landed = _commit(path, "landed")
    top = _commit(path, "top")
    _git(path, "checkout", "-q", "-b", "p2", landed)
    above = _commit(path, "above")
    _git(path, "checkout", "-q", "main")
    if cut == "replace-ref":
        _git(path, "replace", "--graft", top)
    else:
        (path / ".git" / "info").mkdir(exist_ok=True)
        (path / ".git" / "info" / "grafts").write_text(top + "\n", encoding="utf-8")
    if cut == "grafts-file" and _git(path, "rev-list", "--count", "main") != "1":
        pytest.skip("this git does not read a grafts file")
    assert _git(path, "rev-list", "--count", "main") == "1"
    pulls = [_pull(1, landed), _pull(2, above)]
    code, out = _run({"path": path, "main": top}, pulls, tmp_path, "--only", "2")
    assert (code, out) == (0, "#2 is above no open pull request.\n")


def test_a_head_sha_in_capitals_is_the_same_commit(repo: dict, tmp_path: Path) -> None:
    # git reads a commit id in either case, and so does the list's check of one.
    pulls = [_pull(1, repo["a"].upper()), _pull(2, repo["b"])]
    code, out = _run(repo, pulls, tmp_path, "--only", "2")
    assert code == 1 and out.startswith("#2 carries the commits of #1, still open.")


def test_two_pull_requests_with_one_head_in_two_cases_are_not_compared(
    repo: dict, tmp_path: Path
) -> None:
    # The id in capitals is the same commit, and two pull requests with one head commit are not
    # compared with each other.
    pulls = [_pull(3, repo["b"]), _pull(7, repo["b"].upper())]
    for only in ("3", "7"):
        code, out = _run(repo, pulls, tmp_path, "--only", only)
        assert (code, out) == (0, f"#{only} is above no open pull request.\n")


def test_an_event_head_in_capitals_is_the_head_the_list_gives(repo: dict, tmp_path: Path) -> None:
    # The event's head commit is compared in lower case too: given in capitals, it is still the
    # head #3 has, and the two are not compared.
    pulls = [_pull(3, repo["b"]), _pull(7, repo["b"])]
    code, out = _run(repo, pulls, tmp_path, "--only", "7", "--event-head", repo["b"].upper())
    assert (code, out) == (0, "#7 is above no open pull request.\n")


def test_a_closed_row_is_left_out_unread(repo: dict, tmp_path: Path) -> None:
    # A closed pull request is no one's to wait for, whatever else its row holds.
    closed = {**_pull(1, repo["a"]), "state": "closed", "head": {"sha": None}, "number": "1"}
    assert _run(repo, [closed, _pull(2, repo["b"])], tmp_path, "--only", "2") == (
        0, "#2 is above no open pull request.\n"
    )


def test_the_same_instant_in_another_time_zone_is_the_same_commit(tmp_path: Path) -> None:
    # The key holds the author date as a Unix time, so a copy that writes the same instant in
    # another time zone is the same commit, and the pull request that carries it shares it.
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    tree = _git(path, "rev-parse", f"{root}^{{tree}}")

    def made(zone: str, parent: str, message: bytes) -> str:
        who = f"t <t@example.invalid> 1700000000 {zone}"
        body = f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n".encode()
        done = subprocess.run(
            ["git", "-C", str(path), "hash-object", "-t", "commit", "-w", "--stdin"],
            input=body + message + b"\n", capture_output=True, check=True,
        )
        return done.stdout.decode().strip()

    lower = made("+0000", root, b"shared")
    copy = made("+1300", root, b"shared")
    above = made("+0000", copy, b"above")
    pulls = [_pull(1, lower), _pull(2, above)]
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: [1]}


def test_a_subject_that_ends_in_a_character_strip_takes_off_is_its_own(tmp_path: Path) -> None:
    # Read with each line stripped, "x\x0b" and "x" from one author in one second would be one
    # subject, and the two commits one commit.
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    pulls = [_pull(1, _raw_commit(path, root, b"x\x0b", 1700000000)),
             _pull(2, _raw_commit(path, root, b"x", 1700000000))]
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: []}


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg is not installed")
def test_signed_commits_put_no_signature_lines_in_the_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # With log.showSignature set, git log writes gpg's lines before each signed commit, and two
    # pull requests whose commits one key signed would share them.
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("GNUPGHOME", str(home))
    try:
        _signed_and_shown(tmp_path)
    finally:
        # gpg starts an agent for the home; stop it, so that no run leaves one behind.
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                       capture_output=True)


def _signed_and_shown(tmp_path: Path) -> None:
    """Two pull requests with one commit each, signed by one key, in a clone that sets
    log.showSignature: git log shows gpg's lines, and the tool shares nothing."""
    subprocess.run(
        ["gpg", "--batch", "--quiet", "--passphrase", "", "--quick-gen-key",
         "t <t@example.invalid>", "ed25519", "sign", "never"],
        check=True, capture_output=True,
    )
    listed = subprocess.run(["gpg", "--list-secret-keys", "--with-colons"],
                            check=True, capture_output=True, text=True).stdout
    key = next(line.split(":")[9] for line in listed.splitlines() if line.startswith("fpr:"))
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    heads = []
    for number in (1, 2):
        _git(path, "checkout", "-q", "-b", f"p{number}", root)
        (path / f"{number}.txt").write_text(str(number), encoding="utf-8")
        _git(path, "add", "-A")
        _git(path, "-c", "gpg.format=openpgp", "-c", f"user.signingkey={key}",
             "commit", "-q", "-S", "-m", f"one {number}")
        heads.append(_git(path, "rev-parse", "HEAD"))
    _git(path, "config", "log.showSignature", "true")
    shown = subprocess.run(["git", "-C", str(path), "log", "-1", "--format=%s", heads[0]],
                           capture_output=True, text=True).stdout
    assert "gpg:" in shown
    pulls = [_pull(1, heads[0]), _pull(2, heads[1])]
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: []}


def test_a_line_the_locale_cannot_write_is_printed_with_escapes(repo: dict, tmp_path: Path) -> None:
    # Under the C locale with UTF-8 mode off, a base branch named in letters the locale cannot
    # write is still named, with escapes, and the run says it cannot tell.
    listed = tmp_path / "pulls.json"
    listed.write_text(json.dumps([_pull(1, repo["a"], base="caf\u00e9")]), encoding="utf-8")
    env = {**os.environ, "LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0"}
    done = subprocess.run(
        [*TOOL_RUN, "--repo", str(repo["path"]), "--pulls", str(listed), "--only", "1",
         "--base", f"main={repo['main']}"], capture_output=True, env=env,
    )
    assert done.returncode == 2, done.stderr
    assert done.stdout == b"Stack order cannot tell: no commit given for the base branch caf\\xe9\n"


def _raw_commit(path: Path, parent: str, message: bytes, when: int = 1700000000) -> str:
    """A commit written as an object, so that its message keeps bytes `git commit` would
    re-encode, with *parent*'s tree and an author and committer date of *when*."""
    tree = _git(path, "rev-parse", f"{parent}^{{tree}}")
    who = f"t <t@example.invalid> {when} +0000"
    head = f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n"
    body = head.encode() + message + b"\n"
    done = subprocess.run(["git", "-C", str(path), "hash-object", "-t", "commit", "-w", "--stdin"],
                          input=body, capture_output=True, check=True)
    return done.stdout.decode().strip()


def _two_from_root(tmp_path: Path, first: bytes, second: bytes) -> tuple[Path, str, list[dict]]:
    """A repository with two branches off its root commit, whose commit messages are *first*
    and *second* as bytes, and the two as pull requests 1 and 2. A message that is not UTF-8
    is written as an object, since `git commit` would re-encode it."""
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    pulls = []
    for number, message in ((1, first), (2, second)):
        try:
            message.decode("utf-8")
        except UnicodeDecodeError:
            pulls.append(_pull(number, _raw_commit(path, root, message, 1700000000 + number)))
            continue
        _git(path, "checkout", "-q", "-b", f"p{number}", root)
        (path / f"{number}.txt").write_text(str(number), encoding="utf-8")
        (tmp_path / "message").write_bytes(message)
        _git(path, "add", "-A")
        _git(path, "commit", "-q", "-F", str(tmp_path / "message"))
        pulls.append(_pull(number, _git(path, "rev-parse", "HEAD")))
    return path, root, pulls


# The characters other than "\n" at which str.splitlines ends a line.
SPLITLINES = ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]


@pytest.mark.parametrize("separator", SPLITLINES)
def test_a_subject_is_one_line_whatever_characters_it_holds(tmp_path: Path, separator: str) -> None:
    # git ends a line of its log with "\n" alone. str.splitlines would end one at each of these
    # as well, and a pipe in text mode turns "\r" into "\n", so two subjects with the same
    # ending after one of them would share it.
    first = f"independent A{separator}same suffix".encode()
    second = f"independent B{separator}same suffix".encode()
    path, root, pulls = _two_from_root(tmp_path, first, second)
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: []}


NOT_ASCII = [("café".encode(), "naïve".encode()), (b"caf\xe9", b"na\xefve")]
TOOL_RUN = [sys.executable, str(TOOL)]


@pytest.mark.parametrize("subjects", NOT_ASCII)
def test_a_subject_that_is_not_ascii_is_read_under_the_c_locale(
    tmp_path: Path, subjects: tuple
) -> None:
    # The tool run in a process of its own under the C locale with UTF-8 mode off, where decoding
    # with the locale is ASCII, on subjects in UTF-8 and on subjects in bytes that are not UTF-8,
    # which a commit message can hold.
    path, root, pulls = _two_from_root(tmp_path, *subjects)
    if not subjects[0].isascii():
        log = ["git", "-C", str(path), "log", "-1", "--format=%s", pulls[0]["head"]["sha"]]
        printed = subprocess.run(log, capture_output=True, check=True).stdout
        assert printed == subjects[0] + b"\n"
    listed = tmp_path / "pulls.json"
    listed.write_text(json.dumps(pulls), encoding="utf-8")
    env = {**os.environ, "LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0"}
    done = subprocess.run(
        [*TOOL_RUN, "--repo", str(path), "--pulls", str(listed), "--only", "2",
         "--base", f"main={root}"], capture_output=True, text=True, env=env, encoding="utf-8",
    )
    assert (done.returncode, done.stdout) == (0, "#2 is above no open pull request.\n"), done.stderr


@pytest.mark.parametrize("separator", ["\u2028", "\r"])
def test_a_base_commit_with_a_line_separator_does_not_hide_a_shared_one(
    tmp_path: Path, separator: str
) -> None:
    # Read with str.splitlines, or through a pipe in text mode for "\r", a base commit with the
    # same author and date whose subject is "fix", the separator and more would put the key of
    # a "fix" commit among the base branch's.
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    fix = _raw_commit(path, root, b"fix", 1700000000)
    pulls = [_pull(1, _raw_commit(path, fix, b"one", 1700000001)),
             _pull(2, _raw_commit(path, fix, b"two", 1700000002))]
    main = _raw_commit(path, root, f"fix{separator}more".encode(), 1700000000)
    assert stack_order.beside(path, pulls, {"main": main}) == {1: [], 2: [1]}


def test_two_subjects_that_differ_only_in_bytes_that_are_not_utf8_are_two_commits(
    tmp_path: Path,
) -> None:
    # Decoded with errors="replace" or "ignore", "caf\xe9" and "caf\xe8" would be one subject,
    # and two commits with the same author and second would be one commit.
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    root = _commit(path, "root")
    pulls = [_pull(1, _raw_commit(path, root, b"caf\xe9", 1700000000)),
             _pull(2, _raw_commit(path, root, b"caf\xe8", 1700000000))]
    assert stack_order.beside(path, pulls, {"main": root}) == {1: [], 2: []}


def test_a_repository_that_is_not_one_is_an_error(repo: dict, tmp_path: Path) -> None:
    listed = tmp_path / "pulls.json"
    listed.write_text(json.dumps([_pull(1, repo["a"])]), encoding="utf-8")
    (tmp_path / "not-a-repository").mkdir()
    argv = ["--repo", str(tmp_path / "not-a-repository"), "--pulls", str(listed), "--only", "1",
            "--base", f"main={repo['main']}"]
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        assert stack_order.main(argv) == 2
    assert printed.getvalue() == (
        f"Stack order cannot tell: {tmp_path / 'not-a-repository'} is not a git repository\n"
    )


def test_a_shallow_clone_is_an_error(tmp_path: Path) -> None:
    # Shallow at the head of main, the clone lacks main's older history, so two pull
    # requests built on an older commit of main would seem to share that commit.
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    root = _commit(origin, "root")
    tips = {}
    for number, name in ((1, "one"), (2, "two")):
        _git(origin, "checkout", "-q", "-b", name, root)
        tips[number] = _commit(origin, name)
    _git(origin, "checkout", "-q", "main")
    _commit(origin, "m1")
    main = _commit(origin, "m2")
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "--depth", "1", origin.as_uri(), str(clone)], check=True)
    _git(clone, "fetch", "-q", "origin", "one:refs/heads/one", "two:refs/heads/two")
    assert _git(clone, "rev-parse", "--is-shallow-repository") == "true"
    shallow = {"path": clone, "main": main}
    pulls = [_pull(n, sha) for n, sha in tips.items()]
    assert _run(shallow, pulls, tmp_path, "--only", "2") == (2, (
        f"Stack order cannot tell: {clone} is a shallow clone, where a commit the base branch "
        "has can look like one it lacks; fetch its whole history (git fetch --unshallow)\n"))
    # Without the refusal it would fail #2 for the commit both are built on.
    assert stack_order.beside(clone, pulls, {"main": main}) == {1: [], 2: [1]}
    _git(clone, "fetch", "-q", "--unshallow", "origin")
    assert stack_order.beside(clone, pulls, {"main": main}) == {1: [], 2: []}
    above_none = "#2 is above no open pull request.\n"
    assert _run(shallow, pulls, tmp_path, "--only", "2") == (0, above_none)


def test_a_shallow_clone_would_mislead_the_first_rule_too(tmp_path: Path) -> None:
    # #5's branch reached main by a merge commit older than the shallow boundary, and #6 is
    # built on it. In the shallow clone #5's head looks unmerged, so the first rule would say
    # #6 carries it; the tool refuses, and after --unshallow #6 is above nothing.
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    root = _commit(origin, "root")
    _git(origin, "checkout", "-q", "-b", "e", root)
    e = _commit(origin, "e")
    _git(origin, "checkout", "-q", "-b", "f", e)
    f = _commit(origin, "f")
    _git(origin, "checkout", "-q", "main")
    _git(origin, "merge", "-q", "--no-ff", "--no-edit", e)
    main = _commit(origin, "m2")
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "--depth", "1", origin.as_uri(), str(clone)], check=True)
    _git(clone, "fetch", "-q", "origin", "e:refs/heads/e", "f:refs/heads/f")
    pulls = [_pull(5, e), _pull(6, f)]
    assert _run({"path": clone, "main": main}, pulls, tmp_path, "--only", "6")[0] == 2
    assert stack_order.below(clone, pulls, {"main": main}) == {5: [], 6: [5]}
    _git(clone, "fetch", "-q", "--unshallow", "origin")
    assert stack_order.below(clone, pulls, {"main": main}) == {5: [], 6: []}


@pytest.mark.parametrize("where", ["subdirectory", "worktree"])
def test_a_shallow_clone_is_refused_from_a_subdirectory_or_a_worktree(
    tmp_path: Path, where: str
) -> None:
    # git answers for the repository wherever --repo points inside it, where a test of a file
    # .git/shallow under --repo would find none.
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    root = _commit(origin, "root")
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "--depth", "1", origin.as_uri(), str(clone)], check=True)
    if where == "subdirectory":
        inside = clone / "sub"
        inside.mkdir()
    else:
        inside = tmp_path / "linked"
        _git(clone, "worktree", "add", "-q", "--detach", str(inside))
    code, out = _run({"path": inside, "main": root}, [_pull(1, root)], tmp_path, "--only", "1")
    assert code == 2 and "is a shallow clone" in out


def test_a_list_that_cannot_be_read_is_an_error(repo: dict, tmp_path: Path) -> None:
    listed = tmp_path / "pulls.json"
    listed.write_text("{not json", encoding="utf-8")
    argv = ["--repo", str(repo["path"]), "--only", "1", "--pulls"]
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        assert stack_order.main([*argv, str(listed)]) == 2
        assert stack_order.main([*argv, str(tmp_path / "absent.json")]) == 2
    assert printed.getvalue().count("Stack order cannot tell: cannot read the list") == 2


def test_git_that_cannot_be_run_or_fails_is_an_error(
    repo: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pulls = [_pull(1, repo["a2"]), _pull(2, repo["b"])]
    real = stack_order._git
    cases = (
        (lambda args: args[:2] == ("merge-base", "--is-ancestor"), "git merge-base failed for "),
        (
            lambda args: args[:2] == ("rev-parse", "--is-shallow-repository"),
            "git rev-parse --is-shallow-repository failed for ",
        ),
        (lambda args: args[:1] == ("log",), "git log failed for "),
        # Only the log of the base branch, read for its copies of shared commits.
        (lambda args: args[:1] == ("log",) and ".." not in args[-1], "git log failed for "),
    )
    for fails, says in cases:

        def failing(repo_path: Path, *args: str, fails=fails):
            if fails(args):
                return subprocess.CompletedProcess(args, 128, "", "fatal: made to fail here")
            return real(repo_path, *args)

        monkeypatch.setattr(stack_order, "_git", failing)
        code, out = _run(repo, pulls, tmp_path, "--only", "2")
        assert code == 2, out
        assert out.startswith("Stack order cannot tell: " + says)
        assert out.endswith(": fatal: made to fail here\n")
    monkeypatch.setattr(stack_order, "_git", real)
    monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))
    code, out = _run(repo, pulls, tmp_path, "--only", "2")
    assert code == 2 and out.startswith("Stack order cannot tell: git could not be run: ")


def test_what_git_writes_on_a_failure_is_its_error_alone(repo: dict) -> None:
    # With a grafts file of os.devnull, git would write its advice on grafts files before every
    # error it reports, and what git writes on a failure goes into the tool's message.
    done = stack_order._git(repo["path"], "merge-base", "--is-ancestor", repo["a"], "1" * 40)
    assert done.returncode == 128
    assert done.stderr.startswith("fatal: ") and "hint:" not in done.stderr


def test_a_git_that_does_not_say_whether_the_clone_is_shallow_is_an_error(
    repo: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # git before 2.15 prints back an option of rev-parse it does not know, and that is not "false".
    real = stack_order._git

    def old_git(repo_path: Path, *args: str):
        if args == ("rev-parse", "--is-shallow-repository"):
            return subprocess.CompletedProcess(args, 0, "--is-shallow-repository\n", "")
        return real(repo_path, *args)

    monkeypatch.setattr(stack_order, "_git", old_git)
    code, out = _run(repo, [_pull(1, repo["a"])], tmp_path, "--only", "1")
    assert code == 2
    assert out.startswith("Stack order cannot tell: git does not say whether ")


def test_the_tool_answers_help_with_docstrings_stripped() -> None:
    done = subprocess.run(
        [sys.executable, "-OO", str(TOOL), "--help"], capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 0 and "--only" in done.stdout


def test_the_workflow_keeps_its_events_permissions_and_name() -> None:
    source = WORKFLOW.read_text(encoding="utf-8")
    code = re.sub(r"^\s*#.*\n", "", source, flags=re.M)
    assert re.search(
        r"^on:\n  pull_request:\n"
        r"    types: \[opened, synchronize, reopened, ready_for_review, converted_to_draft\]\n\n"
        r"permissions:\n  contents: read\n  pull-requests: read\n",
        code,
        re.M,
    )
    assert "pull_request_target" not in code
    # A cancelled run, a skipped job and a run a paths filter left out each keep a
    # required check from saying what it found.
    assert not re.search(r"^concurrency:|^\s+if:|^\s+paths(-ignore)?:", code, re.M)
    assert not re.search(r"continue-on-error", code)
    # The tool reads whether one commit carries another, which needs the history,
    # and the fetches the comments call anonymous need a checkout without a token.
    checkout = r"^          fetch-depth: 0\n          persist-credentials: false\n"
    assert re.search(checkout, code, re.M)
    # The step is run below with the flags `shell: bash` gives it.
    assert re.search(r"^        shell: bash\n", code, re.M)
    # CONTRIBUTING.md names the check, and the failing lines name the section.
    assert re.search(r"^  order:\n    name: Stack order\n", code, re.M)
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "`Stack order`" in contributing
    assert "\n## Pull requests that build on one another\n" in contributing
    for under, aside in (([1], []), ([], [1])):
        assert stack_order._lines(_pull(2, ABSENT), under, aside, 1)[1][0].endswith(SEE)


def _workflow_script() -> str:
    block = re.search(
        r"^        run: \|\n((?:          [^\n]*\n)+)", WORKFLOW.read_text(encoding="utf-8"), re.M
    )
    assert block is not None, "the workflow must keep its literal Bash block"
    return textwrap.dedent(block[1])


# `gh`, as far as the step uses it. It serves GET repos/REPO/pulls from the list in
# $LISTED as the API does: the state parameter filters (open when not given), the
# newest first, in pages of per_page but at most $GH_PAGE_LIMIT, so that a short
# list can span several pages. Without --paginate only the page asked for is
# printed. --jq is applied to each page, as gh applies it. With $GH_FAIL_AFTER the
# read fails after that page.
GH = r'''
import json, os, subprocess, sys
from urllib.parse import parse_qs, urlsplit

args = sys.argv[1:]
if args[:1] != ["api"]:
    sys.exit(f"gh stub: only gh api is served, not {args!r}")
args = args[1:]
paginate = "--paginate" in args
args = [arg for arg in args if arg != "--paginate"]
jq = None
if "--jq" in args:
    at = args.index("--jq")
    jq = args[at + 1]
    del args[at:at + 2]
if len(args) != 1:
    sys.exit(f"gh stub: one endpoint and nothing else, not {args!r}")
url = urlsplit(args[0])
if url.path != "repos/" + os.environ["REPO"] + "/pulls":
    sys.exit(f"gh stub: no such endpoint {url.path!r}")
query = {key: values[-1] for key, values in parse_qs(url.query).items()}
state = query.get("state", "open")
size = min(int(query.get("per_page", "30")), int(os.environ.get("GH_PAGE_LIMIT", "100")))
with open(os.environ["LISTED"], encoding="utf-8") as listed:
    pulls = [{"state": "open", **p} for p in json.load(listed)]
pulls = [pull for pull in pulls if state in ("all", pull["state"])]
pulls.sort(key=lambda pull: pull["number"], reverse=True)
pages = [pulls[at:at + size] for at in range(0, len(pulls), size)] or [[]]
first = int(query.get("page", "1")) - 1
for count, page in enumerate(pages[first:] if paginate else pages[first:first + 1], 1):
    text = json.dumps(page)
    if jq is not None:
        done = subprocess.run(["jq", "-c", jq], input=text, capture_output=True, text=True)
        if done.returncode:
            sys.exit("gh stub: " + done.stderr)
        text = done.stdout.rstrip("\n")
    print(text, flush=True)
    if count == int(os.environ.get("GH_FAIL_AFTER", "0")):
        sys.exit(f"gh stub: the read failed after page {count}")
'''


def _origin(source: Path, tmp_path: Path, heads: dict[int, str], merged_on: str = "") -> Path:
    """A bare copy of *source* as GitHub keeps a repository: main the only branch,
    and for each pull request refs/pull/N/head and refs/pull/N/merge, a merge of
    the head into main, or into *merged_on*: an event's merge commit can be from
    before main last moved, and a re-run checks out the event's.
    """
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(source), str(origin)], check=True)
    main = merged_on or _git(origin, "rev-parse", "refs/heads/main")
    for number, sha in heads.items():
        _git(origin, "update-ref", f"refs/pull/{number}/head", sha)
        merge = _git(origin, "commit-tree", "-p", main, "-p", sha, "-m", f"Merge #{number}",
                     f"{sha}^{{tree}}")
        _git(origin, "update-ref", f"refs/pull/{number}/merge", merge)
    for branch in _git(origin, "for-each-ref", "--format=%(refname)", "refs/heads").split():
        if branch != "refs/heads/main":
            _git(origin, "update-ref", "-d", branch)
    return origin


def _checkout(origin: Path, tmp_path: Path, number: int) -> Path:
    """A clone of *origin* as actions/checkout v7.0.1 leaves it on a pull_request
    event with fetch-depth 0: every branch under refs/remotes/origin/, the tags,
    and the merge commit at refs/remotes/pull/N/merge, checked out detached
    (getRefSpecForAllHistory and getCheckoutInfo in its src/ref-helper.ts).
    """
    checkout = tmp_path / "checkout"
    subprocess.run(
        ["git", "-c", "init.defaultBranch=main", "init", "-q", str(checkout)], check=True
    )
    _git(checkout, "remote", "add", "origin", str(origin))
    _git(checkout, "fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*",
         "+refs/tags/*:refs/tags/*", f"+refs/pull/{number}/merge:refs/remotes/pull/{number}/merge")
    _git(checkout, "checkout", "-q", "--detach", f"refs/remotes/pull/{number}/merge")
    (checkout / "tools").mkdir(exist_ok=True)
    return checkout


def _step(tmp_path: Path, checkout: Path, pulls: list[dict], number: int, **event: str):
    """Run the workflow's step in *checkout* for the event of pull request *number*,
    with `gh` the stub above serving *pulls*. *event* overrides the event's fields
    and adds settings for the stub.
    """
    if sys.platform != "linux" or shutil.which("jq") is None:
        pytest.skip("Bash/jq execution matches the workflow's Ubuntu runner")
    (tmp_path / "listed.json").write_text(json.dumps(pulls), encoding="utf-8")
    stub = tmp_path / "bin" / "gh"
    stub.parent.mkdir()
    stub.write_text(f"#!{sys.executable}\n" + GH, encoding="utf-8")
    stub.chmod(0o755)
    (tmp_path / "runner").mkdir()
    listed = [pull for pull in pulls if pull["number"] == number]
    env = {
        **os.environ,
        "PATH": os.pathsep.join(
            [str(stub.parent), os.path.dirname(sys.executable), os.environ["PATH"]]
        ),
        "LISTED": str(tmp_path / "listed.json"),
        "RUNNER_TEMP": str(tmp_path / "runner"),
        "GH_TOKEN": "unused-local-test-token",
        "REPO": "example/repo",
        "NUMBER": str(number),
        "BASE_REF": listed[0]["base"]["ref"] if listed else "main",
        "HEAD_SHA": listed[0]["head"]["sha"] if listed else "",
        "DRAFT": "true" if listed and listed[0]["draft"] else "false",
        **event,
    }
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", _workflow_script()],
        cwd=checkout,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _held(checkout: Path, sha: str) -> bool:
    done = subprocess.run(["git", "-C", str(checkout), "cat-file", "-e", sha], capture_output=True)
    return done.returncode == 0


def _carries(checkout: Path, ref: str, sha: str) -> bool:
    done = subprocess.run(
        ["git", "-C", str(checkout), "merge-base", "--is-ancestor", sha, ref], capture_output=True
    )
    return done.returncode == 0


@pytest.mark.parametrize(
    ("number", "draft", "code", "says"),
    [
        (3, False, 1, "::error::#3 carries the commits of #1, #2, still open. Merging it"),
        (3, True, 0, "#3 carries the commits of #1, #2, still open. It is a draft"),
        (1, False, 0, "#1 is above no open pull request."),
        (4, False, 0, "#4 is above no open pull request."),
    ],
)
def test_the_workflow_step_in_a_checkout_as_the_runner_leaves_it(
    repo: dict, tmp_path: Path, number: int, draft: bool, code: int, says: str
) -> None:
    heads = {1: repo["a"], 2: repo["b"], 3: repo["c"], 4: repo["d"], 8: repo["f"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads), tmp_path, number)
    assert _git(checkout, "rev-parse", f"refs/remotes/pull/{number}/merge")
    # The checkout holds a head only where main or the merge commit carries it:
    # the step has to fetch the rest.
    for sha in heads.values():
        assert _held(checkout, sha) == any(
            _carries(checkout, ref, sha) for ref in ("HEAD", "refs/remotes/origin/main")
        )
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    # #8 is against another base branch and is not compared.
    pulls = [
        _pull(n, sha, draft=draft and n == number, base="other" if n == 8 else "main")
        for n, sha in heads.items()
    ]
    done = _step(tmp_path, checkout, pulls, number)
    assert done.returncode == code, done.stdout + done.stderr
    assert done.stdout.startswith(says) and done.stdout.count("\n") == 1


def test_the_workflow_step_after_a_push_to_the_lower_one(repo: dict, tmp_path: Path) -> None:
    heads = {1: repo["a2"], 2: repo["b"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads), tmp_path, 2)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    done = _step(tmp_path, checkout, [_pull(n, sha) for n, sha in heads.items()], 2)
    assert (done.returncode, done.stdout) == (1, "::error::" + _shares(2, 1) + "\n"), done.stderr


def test_the_workflow_step_reads_every_page_of_the_list(repo: dict, tmp_path: Path) -> None:
    # Newest first, one to a page: the two below #3 are on the last two pages.
    heads = {1: repo["a"], 2: repo["b"], 3: repo["c"], 4: repo["d"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads), tmp_path, 3)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    pulls = [_pull(n, sha) for n, sha in heads.items()]
    done = _step(tmp_path, checkout, pulls, 3, GH_PAGE_LIMIT="1")
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stdout.startswith("::error::#3 carries the commits of #1, #2, still open.")


def test_the_workflow_step_reads_only_open_pull_requests(repo: dict, tmp_path: Path) -> None:
    # #1 was closed after its squash merge, which left `a` out of main.
    heads = {1: repo["a"], 2: repo["b"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads), tmp_path, 2)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    pulls = [{**_pull(1, repo["a"]), "state": "closed"}, {**_pull(2, repo["b"]), "state": "open"}]
    done = _step(tmp_path, checkout, pulls, 2)
    assert (done.returncode, done.stdout) == (0, "#2 is above no open pull request.\n"), done.stderr


@pytest.mark.parametrize(
    ("listed_draft", "event_draft", "code"),
    [(True, "false", 1), (True, "true", 0), (False, "true", 1), (False, "false", 1)],
)
def test_the_workflow_step_takes_a_draft_from_the_list_and_the_event(
    repo: dict, tmp_path: Path, listed_draft: bool, event_draft: str, code: int
) -> None:
    heads = {1: repo["a"], 2: repo["b"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads), tmp_path, 2)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    pulls = [_pull(1, repo["a"]), _pull(2, repo["b"], draft=listed_draft)]
    done = _step(tmp_path, checkout, pulls, 2, DRAFT=event_draft)
    assert done.returncode == code, done.stdout + done.stderr


def test_the_workflow_step_reads_the_base_branch_as_it_is_when_it_runs(
    repo: dict, tmp_path: Path
) -> None:
    # `f` is above `e` on main as it was at `root`. Since then `e` has merged.
    # The event's merge commit was made on `root`, the checkout's own copy of
    # main is made stale too, and the event names a base branch the pull
    # request has since left: the step reads the branch again.
    heads = {5: repo["e"], 6: repo["f"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads, repo["root"]), tmp_path, 6)
    assert _git(checkout, "rev-parse", "HEAD^1") == repo["root"]
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    _git(checkout, "update-ref", "refs/remotes/origin/main", repo["root"])
    pulls = [_pull(n, sha) for n, sha in heads.items()]
    done = _step(tmp_path, checkout, pulls, 6, BASE_REF="a-branch-that-is-gone")
    assert (done.returncode, done.stdout) == (0, "#6 is above no open pull request.\n"), done.stderr


def test_the_workflow_step_fails_when_the_list_was_not_read_whole(
    repo: dict, tmp_path: Path
) -> None:
    # The read fails after the page that holds #2 and before the one that holds
    # #1. On that part of the list alone #2 would pass.
    heads = {1: repo["a"], 2: repo["b"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads), tmp_path, 2)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    pulls = [_pull(n, sha) for n, sha in heads.items()]
    done = _step(tmp_path, checkout, pulls, 2, GH_PAGE_LIMIT="1", GH_FAIL_AFTER="1")
    assert done.returncode != 0 and done.stdout == "", done.stdout + done.stderr


def test_the_workflow_step_cannot_tell_when_the_list_lacks_the_pull_request(
    repo: dict, tmp_path: Path
) -> None:
    checkout = _checkout(_origin(repo["path"], tmp_path, {1: repo["a"]}), tmp_path, 1)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    done = _step(tmp_path, checkout, [], 1)
    assert done.returncode == 2
    assert done.stdout == (
        "::error::Stack order cannot tell: #1 is not in the list of open pull requests\n"
    )


def test_the_workflow_step_cannot_tell_when_a_head_is_not_fetched(
    repo: dict, tmp_path: Path
) -> None:
    # The list names #2, and the repository holds no ref for it.
    checkout = _checkout(_origin(repo["path"], tmp_path, {1: repo["a"]}), tmp_path, 1)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    pulls = [_pull(1, repo["a"]), _pull(2, repo["b"])]
    done = _step(tmp_path, checkout, pulls, 1)
    assert done.returncode != 0 and "is above no open pull request" not in done.stdout


def test_the_workflow_step_runs_the_checkouts_copy_of_the_tool(
    repo: dict, tmp_path: Path
) -> None:
    # main carries a tool that only says where it came from. The checkout, the
    # commit the workflow file comes from, carries the real one, whose answer
    # for #2 above #1 is a failure. The step has to run the checkout's.
    work = tmp_path / "work"
    subprocess.run(
        ["git", "clone", "-q", "--branch", "main", str(repo["path"]), str(work)], check=True
    )
    (work / "tools").mkdir()
    (work / "tools" / "stack_order.py").write_text("print('the base branch copy ran')\n",
                                                  encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-q", "-m", "a tool on main")
    heads = {1: repo["a"], 2: repo["b"]}
    checkout = _checkout(_origin(work, tmp_path, heads), tmp_path, 2)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    done = _step(tmp_path, checkout, [_pull(n, sha) for n, sha in heads.items()], 2)
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stdout.startswith("::error::#2 carries the commits of #1, still open.")


def test_the_workflow_step_takes_the_other_heads_as_fetched(repo: dict, tmp_path: Path) -> None:
    # The list still has #1 at a commit a force push took away; the repository
    # has #1 at `a`. Checking #3, which is unrelated, has to read #1 as fetched.
    heads = {1: repo["a"], 3: repo["d"]}
    checkout = _checkout(_origin(repo["path"], tmp_path, heads), tmp_path, 3)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    pulls = [_pull(1, "1" * 40), _pull(3, repo["d"])]
    done = _step(tmp_path, checkout, pulls, 3)
    assert (done.returncode, done.stdout) == (0, "#3 is above no open pull request.\n"), done.stderr


def test_the_workflow_step_takes_the_head_commit_from_the_event(
    repo: dict, tmp_path: Path
) -> None:
    # The list still gives #2 at `d`, from before the push the event is for, which
    # put it on `b`, above #1.
    heads = {1: repo["a"], 2: repo["b"]}
    origin = _origin(repo["path"], tmp_path, heads)
    checkout = _checkout(origin, tmp_path, 2)
    shutil.copy(TOOL, checkout / "tools" / "stack_order.py")
    _git(checkout, "fetch", "-q", "origin", repo["d"])
    # A push after the event moved #2 on to `d`: the run reports on the event's
    # head commit, so `b` is the one compared, not the one fetched.
    _git(origin, "update-ref", "refs/pull/2/head", repo["d"])
    pulls = [_pull(1, repo["a"]), _pull(2, repo["d"])]
    done = _step(tmp_path, checkout, pulls, 2, HEAD_SHA=repo["b"])
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stdout.startswith("::error::#2 carries the commits of #1, still open.")
