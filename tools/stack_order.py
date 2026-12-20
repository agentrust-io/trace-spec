#!/usr/bin/env python3
"""Say whether a pull request sits above another open pull request in a stack.

Work is sometimes sent as several pull requests against one base branch, each
branch carrying the commits of the one before it. The one that carries another's
head commit is above it. Merging the upper one first lands the lower one's
commits with it. After a squash merge they are in the base branch as one commit
under the upper one's title, and the lower one is left open with its work
already merged.

This tool reads a list of open pull requests and a clone that holds their head
commits, and compares pull requests against the same base branch. A pull
request is above another when it carries the other's head commit and that head
commit is not yet in the base branch. It names the ones below, lowest first, and
says which one to merge first, and that it has to be marked ready first if it is
a draft.

A push to the lower one moves its head, and the upper one then carries only the
lower one's earlier commits, or after an amend or a rebase only copies of them.
So a pull request also fails when it shares a commit the base branch lacks with
an open pull request of a lower number, and neither carries the other's head
commit. A copy counts as the same commit while it has the commit's author email,
author date and subject, which a rebase and a cherry-pick keep, and an amend
keeps unless it changes the subject or the email. A copy the base branch has
already, from a rebase merge or a cherry-pick, does not count. The commits
cannot say which of the two is below, and the tool takes the lower number to be
below, as a stack is opened from the bottom up. The one with the lower number
does not fail for it.

A draft passes, with a line that says what it carries, because GitHub does not
merge a draft. Two pull requests with one head commit are not compared with each
other.

The list is the pages of ``GET /repos/OWNER/REPO/pulls?state=open`` joined into
one, or any JSON list of objects with ``number``, ``head.sha`` and ``base.ref``;
``state`` and ``draft`` are read when present and not null, and a row without
them is an open pull request that is not a draft. ``--fetched`` takes the head
commits from refs in the clone instead, where they are there, since the list can
lag behind a push, and ``--event-head`` and ``--event-draft`` say what the event
that started the run gives for the one asked about. The head commits have to be
in the clone: fetch ``refs/pull/N/head`` first. With ``--only`` that is the head
commit of every pull request against the same base branch as the one asked
about, and without it every head commit in the list. A head commit that is
missing is an error and not a pass, since the tool cannot then tell. So is a row
whose state is other than open, closed or null, and an open row whose number is
not an integer, whose head.sha is not 40 hexadecimal digits, whose base.ref is not
a string, or whose draft is other than true, false or null; a closed row is left
out unread. So is a shallow clone,
and a git that does not say whether the clone is shallow: there the base branch's
history stops at the shallow boundary, so a commit the base branch has can look
like one it lacks, and either rule can fail a pull request that is in no stack. A
replace ref or a grafts file can cut the history the same way, and git does not
call that shallow, so the tool reads the history without them, and without the
lines log.showSignature puts in the log for a signed commit. Commit ids are read
in lower case, so that one commit given in two cases is one.

The tool reads the repository and writes nothing. Exit 0: the pull request is
above no open one and shares no commits as above, or is a draft. Exit 1: it is
above at least one, or shares commits as above. Exit 2: the tool could not tell,
or could not parse its arguments.

Usage: ``python tools/stack_order.py --pulls PULLS.json --only NUMBER --base
BRANCH=SHA [--fetched PREFIX] [--event-head SHA] [--event-draft true|false]
[--repo PATH] [--annotate]``. Without ``--only`` it reports on every pull
request in the list.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

Pull = dict[str, Any]


# A commit id as the API gives one: 40 hexadecimal digits, which git reads in either case.
_SHA = re.compile(r"[0-9a-fA-F]{40}")

class CannotTell(Exception):
    """The inputs do not let the tool answer."""


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    # git writes commit messages in i18n.logOutputEncoding, UTF-8 unless it is set, whatever the
    # locale, and a message can hold bytes that are not UTF-8: surrogateescape reads every byte,
    # the same way under any locale. The
    # output is read as bytes and decoded here, since a pipe in text mode turns "\r" and "\r\n"
    # into "\n", and a subject can hold "\r".
    # Replace refs and a grafts file are left out: either can cut the base branch's history
    # as a shallow clone does, and git does not call that shallow. log.showSignature is off:
    # it puts gpg's lines for each signed commit in the log, and one key's lines are alike.
    try:
        done = subprocess.run(
            ["git", "-c", "advice.graftFileDeprecated=false", "-c", "log.showSignature=false",
             "-C", str(repo), *args],
            capture_output=True,
            env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull},
        )
    except OSError as error:
        raise CannotTell(f"git could not be run: {error}") from error
    return subprocess.CompletedProcess(
        done.args,
        done.returncode,
        done.stdout.decode("utf-8", "surrogateescape"),
        done.stderr.decode("utf-8", "surrogateescape"),
    )


def _present(repo: Path, sha: str) -> bool:
    return _git(repo, "cat-file", "-e", f"{sha}^{{commit}}").returncode == 0


def _is_ancestor(repo: Path, older: str, newer: str) -> bool:
    done = _git(repo, "merge-base", "--is-ancestor", older, newer)
    if done.returncode not in (0, 1):
        raise CannotTell(f"git merge-base failed for {older} and {newer}: {done.stderr.strip()}")
    return done.returncode == 0


def _commits_between(repo: Path, older: str, newer: str) -> int:
    done = _git(repo, "rev-list", "--count", f"{older}..{newer}")
    if done.returncode != 0:
        raise CannotTell(f"git rev-list failed for {older}..{newer}: {done.stderr.strip()}")
    return int(done.stdout)


def _authored(repo: Path, head: str, base: str) -> set[str]:
    """The commits *head* has that *base* lacks, each as its author email, author date
    and subject. A rebase and a cherry-pick keep all three, and an amend keeps them
    unless it changes the subject or the email, so such a copy is the same commit
    here."""
    done = _git(repo, "log", "--format=%ae%x00%at%x00%s", f"{base}..{head}")
    if done.returncode != 0:
        raise CannotTell(f"git log failed for {base}..{head}: {done.stderr.strip()}")
    # One commit to a line, and a line ends at "\n" alone: str.splitlines would also end one at a
    # character such as U+2028 or \x1c inside a subject.
    return {line for line in done.stdout.split("\n") if line}


def _share_beyond(repo: Path, one: str, other: str, base: str) -> bool:
    """Whether *one* and *other* have a commit, or a copy of one, that *base* lacks.
    A commit the base branch has a copy of, from a rebase merge or a cherry-pick, is
    not counted: its work has landed."""
    shared = _authored(repo, one, base) & _authored(repo, other, base)
    if not shared:
        return False
    done = _git(repo, "log", "--format=%ae%x00%at%x00%s", base)
    if done.returncode != 0:
        raise CannotTell(f"git log failed for {base}: {done.stderr.strip()}")
    return bool(shared - set(done.stdout.split("\n")))


def _check(repo: Path, pulls: list[Pull], bases: dict[str, str]) -> None:
    for pull in pulls:
        if not _present(repo, pull["head"]["sha"]):
            raise CannotTell(
                f"the head commit of #{pull['number']} is not in the clone; "
                f"fetch refs/pull/{pull['number']}/head first"
            )
    for branch, sha in bases.items():
        if not _present(repo, sha):
            raise CannotTell(f"the commit given for {branch} is not in the clone: {sha}")


def _base_of(pull: Pull, bases: dict[str, str]) -> str:
    base = bases.get(pull["base"]["ref"])
    if base is None:
        raise CannotTell(f"no commit given for the base branch {pull['base']['ref']}")
    return base


def below(
    repo: Path, pulls: list[Pull], bases: dict[str, str], only: int | None = None
) -> dict[int, list[int]]:
    """For each pull request in *pulls*, the open ones it is above, lowest first.

    *bases* maps a base branch to the commit it is at. A pull request whose head
    commit is already in its base branch has merged, whatever its page says, so
    nothing is above it. With *only*, the answer is worked out for that pull
    request alone; every head in *pulls* still has to be in the clone.
    """
    _check(repo, pulls, bases)
    out: dict[int, list[int]] = {}
    for upper in pulls:
        if only is not None and upper["number"] != only:
            continue
        head = upper["head"]["sha"]
        base = _base_of(upper, bases)
        under = [
            lower
            for lower in pulls
            if lower["number"] != upper["number"]
            and lower["head"]["sha"] != head
            and lower["base"]["ref"] == upper["base"]["ref"]
            and _is_ancestor(repo, lower["head"]["sha"], head)
            and not _is_ancestor(repo, lower["head"]["sha"], base)
        ]
        # The lowest is the one furthest from the upper head.
        under.sort(
            key=lambda lower: _commits_between(repo, lower["head"]["sha"], head), reverse=True
        )
        out[upper["number"]] = [lower["number"] for lower in under]
    return out


def beside(
    repo: Path, pulls: list[Pull], bases: dict[str, str], only: int | None = None
) -> dict[int, list[int]]:
    """For each pull request in *pulls*, the open ones of a lower number that share
    a commit with it that the base branch lacks, where neither carries the other's
    head commit. The commits cannot say which is below; the lower number is taken
    to be. In number order.
    """
    _check(repo, pulls, bases)
    out: dict[int, list[int]] = {}
    for pull in pulls:
        if only is not None and pull["number"] != only:
            continue
        head = pull["head"]["sha"]
        base = _base_of(pull, bases)
        out[pull["number"]] = sorted(
            other["number"]
            for other in pulls
            if other["number"] < pull["number"]
            and other["head"]["sha"] != head
            and other["base"]["ref"] == pull["base"]["ref"]
            and not _is_ancestor(repo, other["head"]["sha"], head)
            and not _is_ancestor(repo, head, other["head"]["sha"])
            and _share_beyond(repo, head, other["head"]["sha"], base)
        )
    return out


SEE = 'See CONTRIBUTING.md, "Pull requests that build on one another".'


def first(repo: Path, pulls: list[Pull], candidates: list[int]) -> int:
    """The one of *candidates* to merge first: the lowest number among those that
    carry no other one's head commit. A pull request that shares commits with a
    lower one under the second rule is never the lowest number, so the second rule
    needs no test here."""
    by_number = {pull["number"]: pull for pull in pulls}
    pool = [by_number[n] for n in candidates]
    bottom = [
        lower
        for lower in pool
        if not any(
            other is not lower
            and other["head"]["sha"] != lower["head"]["sha"]
            and _is_ancestor(repo, other["head"]["sha"], lower["head"]["sha"])
            for other in pool
        )
    ]
    return int(min(bottom or pool, key=lambda pull: pull["number"])["number"])


def _open(item: dict[str, Any]) -> bool:
    """Whether a row of the list is an open pull request. A state that is null is read as one
    that is not there, which is open; one that is neither open nor closed, such as "OPEN", is
    an error, since reading it as closed would leave the row out and pass the one above it."""
    state = item.get("state")
    if state is not None and state not in ("open", "closed"):
        raise CannotTell(
            "a pull request in the list has a state that is neither open nor closed: "
            f"number {item.get('number')!r}, state {state!r}"
        )
    return state != "closed"


def _row(item: dict[str, Any]) -> Pull:
    """A pull request of the list, its fields checked and not coerced: a draft of "false" read
    as true would pass a ready pull request, and a number the list gives as a string or a float
    is not the pull request's number. A draft that is null is read as one that is not there.
    The message names the field."""
    number, draft = item.get("number"), item.get("draft")
    head, base = item.get("head"), item.get("base")
    sha = head.get("sha") if isinstance(head, dict) else None
    ref = base.get("ref") if isinstance(base, dict) else None
    if type(number) is not int:
        problem = "a number that is not an integer"
    elif not isinstance(sha, str):
        problem = "no head.sha string"
    elif not _SHA.fullmatch(sha):
        problem = "a head.sha that is not 40 hexadecimal digits"
    elif not isinstance(ref, str):
        problem = "no base.ref string"
    elif draft is not None and type(draft) is not bool:
        problem = "a draft other than true, false or null"
    else:
        # In lower case, as the API gives it, so that the same commit compares equal.
        return {
            "number": number,
            "head": {"sha": sha.lower()},
            "base": {"ref": ref},
            "draft": bool(draft),
        }
    raise CannotTell(
        f"a pull request in the list has {problem}: number {number!r}, head.sha {sha!r}, "
        f"base.ref {ref!r}, draft {draft!r}"
    )


def _lines(
    pull: Pull, under: list[int], aside: list[int], lowest: int, lowest_draft: bool = False
) -> tuple[bool, list[str]]:
    """Whether *pull* fails, and the line that says why or why not. *lowest* is the one to
    merge first, and *lowest_draft* whether it is a draft, which has to be marked ready
    before it can be merged."""
    number = pull["number"]
    if not under and not aside:
        return False, [f"#{number} is above no open pull request."]
    said = []
    if under:
        names = ", ".join(f"#{n}" for n in under)
        carried = "that pull request" if len(under) == 1 else f"those {len(under)} pull requests"
        said.append(f"#{number} carries the commits of {names}, still open.")
        if not pull.get("draft"):
            said.append(f"Merging it now would land {carried} with it.")
    if aside:
        names = ", ".join(f"#{n}" for n in aside)
        whose = "its head commit" if len(aside) == 1 else "their head commits"
        who = "It also" if under else f"#{number}"
        said.append(f"{who} shares commits with {names}, still open, without carrying {whose}, "
                    "and the check takes the lower number to be below.")
    merge = f"Mark #{lowest} ready and merge it first" if lowest_draft else f"Merge #{lowest} first"
    if pull.get("draft"):
        said.append(f"It is a draft, which cannot be merged, so nothing is stopped. {merge}.")
        return False, [" ".join(said)]
    said.append(f"{merge}, or make #{number} a draft until then.")
    if aside:
        said.append("To bring it up to date, rebase it on the head commit of the one below, or "
                    "on the base branch if both were built on a pull request that has since "
                    "merged.")
    said.append(SEE)
    return True, [" ".join(said)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else "")
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--pulls", type=Path, required=True, help="JSON list of open pull requests")
    parser.add_argument("--base", action="append", default=[], metavar="BRANCH=SHA",
                        help="the commit a base branch is at; give one for each base branch")
    parser.add_argument("--only", type=int, help="report on this pull request alone")
    parser.add_argument("--fetched", metavar="PREFIX",
                        help="take each pull request's head commit from PREFIX/NUMBER in the "
                        "clone where that ref is there, in place of the list's")
    parser.add_argument("--event-head", metavar="SHA",
                        help="with --only, the head commit the event that started the run gives; "
                        "it replaces the list's, which can lag behind a push")
    parser.add_argument("--event-draft", choices=("true", "false"),
                        help="with --only, whether the event that started the run says the pull "
                        "request is a draft; it passes as a draft only if the list says so too")
    parser.add_argument("--annotate", action="store_true",
                        help="prefix a failing line with ::error:: for a workflow log")
    args = parser.parse_args(argv)

    try:
        try:
            listed = json.loads(args.pulls.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise CannotTell(f"cannot read the list of pull requests: {error}") from error
        if not isinstance(listed, list) or not all(isinstance(item, dict) for item in listed):
            raise CannotTell("the list of pull requests is not a JSON list of objects")
        pulls: list[Pull] = [_row(item) for item in listed if _open(item)]
        bases = {}
        for item in args.base:
            branch, separator, sha = item.rpartition("=")
            if not separator or not branch or not sha:
                raise CannotTell(f"--base takes BRANCH=SHA, got {item!r}")
            bases[branch] = sha
        if (args.event_draft is not None or args.event_head) and args.only is None:
            raise CannotTell("--event-head and --event-draft are read only with --only")
        if _git(args.repo, "rev-parse", "--git-dir").returncode != 0:
            raise CannotTell(f"{args.repo} is not a git repository")
        shallow = _git(args.repo, "rev-parse", "--is-shallow-repository")
        if shallow.returncode != 0:
            raise CannotTell(
                f"git rev-parse --is-shallow-repository failed for {args.repo}: "
                f"{shallow.stderr.strip()}"
            )
        if shallow.stdout.strip() not in ("true", "false"):
            raise CannotTell(
                f"git does not say whether {args.repo} is a shallow clone, as git 2.15 and later "
                f"do: {shallow.stdout.strip()!r}"
            )
        if shallow.stdout.strip() == "true":
            raise CannotTell(
                f"{args.repo} is a shallow clone, where a commit the base branch has can look "
                "like one it lacks; fetch its whole history (git fetch --unshallow)"
            )
        if args.fetched:
            for pull in pulls:
                ref = f"{args.fetched}/{pull['number']}^{{commit}}"
                done = _git(args.repo, "rev-parse", "--verify", "--quiet", ref)
                if done.returncode == 0:
                    pull["head"]["sha"] = done.stdout.strip()
        if args.only is not None:
            chosen = [pull for pull in pulls if pull["number"] == args.only]
            if not chosen:
                raise CannotTell(f"#{args.only} is not in the list of open pull requests")
            if args.event_draft == "false":
                # The list can lag behind the event that marked it ready.
                chosen[0]["draft"] = False
            if args.event_head:
                chosen[0]["head"]["sha"] = args.event_head.lower()
            # Only the pull requests against the same base can be below it.
            pulls = [pull for pull in pulls if pull["base"]["ref"] == chosen[0]["base"]["ref"]]
        stacks = below(args.repo, pulls, bases, args.only)
        shares = beside(args.repo, pulls, bases, args.only)
        firsts = {
            n: first(args.repo, pulls, shares[n] + stacks[n])
            for n in stacks
            if shares[n] or stacks[n]
        }
    except CannotTell as error:
        print(f"{'::error::' if args.annotate else ''}Stack order cannot tell: {error}")
        return 2

    drafts = {pull["number"]: bool(pull.get("draft")) for pull in pulls}
    failed = 0
    for pull in sorted(pulls, key=lambda pull: pull["number"]):
        if args.only is not None and pull["number"] != args.only:
            continue
        n = pull["number"]
        lowest = firsts.get(n, 0)
        fails, lines = _lines(pull, stacks[n], shares[n], lowest, drafts.get(lowest, False))
        failed += fails
        for line in lines:
            print(f"{'::error::' if fails and args.annotate else ''}{line}")
    if args.only is None:
        print(
            f"{len(pulls)} open pull request(s) read, {failed} not a draft and above another "
            "open one or sharing commits with one."
        )
    return 1 if failed else 0


if __name__ == "__main__":
    # A line that names a branch or state of the list in letters the locale cannot write is
    # printed with escapes, not left to end the run in a traceback.
    sys.stdout.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
    sys.exit(main())
