# Contributing to TRACE

This page explains how to propose a change to TRACE and what reviewers will ask for. Small fixes such as typos and broken links can go straight to a pull request; changes to the rules every implementation must follow need more discussion and a named organization behind them, as described below.

AgenTrust is an independent open-source project. No company funds, owns or directs it; contributions are voluntary.

TRACE is an open specification. Contributions are welcome in four areas: the specification text, the JSON Schema, the examples, and the conformance test suite (in [trace-spec/conformance](https://github.com/agentrust-io/trace-spec/tree/main/conformance)).

## Running the reference-library checks

Install the development dependencies and run the suite from the repository root:

```bash
pip install -e ".[dev]"
pytest
ruff check src tests scripts tools
python tools/check_dashes.py
mypy src/agentrust_trace
mypy tools/stack_order.py
```

Pytest is configured to import `src/agentrust_trace` from the checkout. A stale
wheel installed elsewhere in the environment must not shadow the code under
test; a regression test fails with the resolved import path if that guarantee is
lost.

A check turning green is not a review of the edit that turned it green. Each of
these was built to see one thing, and none of them sees what your repair
introduced. `tools/check_dashes.py` bans four characters and prints the form to
use instead, and it cannot tell whether you used that form. Take an en dash out
of a range, put a bare `to` in its place, and you have `1to3` where `1 to 3` was
meant, with the check passing: a ban on a character cannot see the shape of the
replacement. Read the changed line in the shape a reader meets it, rendered
rather than as source, and run something that could have caught the new mistake.
The check you just fixed is not that something.

## Before a pull request is reviewed

In short: the automated tests must pass, and a bug fix must come with a test that would have caught the bug.

A pull request gets a full review once every `test` job of the `CI` workflow,
which runs the checks above, succeeds on its head commit. Other checks on the
pull request, such as the maintainer-approval gate, do not hold a review,
though a reviewer may ask about them. If the jobs fail for a reason the pull
request did not cause, such as a failure already on main, the reviewer says so
and reviews it anyway. If the workflow has not run, a Maintainer approves the
run for a first-time contributor after reading the diff, or the reviewer asks
the author to resolve the merge conflict that is stopping it.

A pull request that changes code or a schema to fix a bug, or to make it reject
input it used to accept, also shows in its description a test that fails when
the change is switched off, keeping any names it adds, so that it fails on the
bug or on the input now rejected and not on a missing name. Where the change
adds more than one rejection, give one test for each, each failing when that
rejection is switched off. If no test can observe the change, say so and why.
A reviewer who suspects a simpler fix can propose one in review.

A reason that does not hold counts as missing. Where the pull request's own
change makes the jobs fail, or a test is missing, the reviewer's first review
asks for what is missing and points here, and goes no further until it is
there. This applies to every author. Pull requests already open when this
section was added are reviewed as before.

Issues are not held to this. An issue about the reference library helps most
when it names the commit or release it was found at and gives a reproduction
that runs there.

Separately, and not a condition for review: before opening a pull request,
have the description and the diff read by someone who has seen none of your
work, such as another contributor or a new AI agent session given the
repository and the sources the description cites. Say in the description what
that reader found and what you changed because of it.

## Reviewing your own pull request

In short: before you open it, read the change the way a reviewer will, and
put what you found in the description. None of this is a condition for
review. "Before a pull request is reviewed" says what is.

1. Every number in the description was measured on the commit you are
   opening, by a command you name, with its unit: tests or cases, lines or
   occurrences. After an amend, measure again. Where a tool printed the
   number, read what it counted. The Review bar job summary, for one, is
   built from the tests the pull request itself supplies, as
   `tools/review_bar.py` says.

2. Write the inputs that were run, not the class they belong to. A list of
   the values a check now rejects can be checked and cannot be wider than
   what was run; "rejects malformed input" can be neither.

3. An issue, pull request or discussion the description names is part of the
   pull request. Read each one, and whatever it names as its own origin,
   before writing the description: what it settled you are not reopening,
   and what it asked for you are answering.

4. One behaviour is stated in several places, and an edit leaves one of them
   stale. The suite pins the two packaged copies of `schema/trace-claim.json`
   to it, one as parsed JSON and one byte for byte, so those turn red, and
   holds `docs/schema.md` to a row per field, a mention per enum value and,
   for two tables, the required flags. A wrong description stays green unless
   it omits a digest algorithm its field's pattern admits. For the rest, the
   README of the example set you touched, the docs page that describes the
   behaviour, the changelog entry and the description, assume nothing checks them
   unless you find the test, and read each after the last edit, counts and
   names first.

5. For a sentence in the specification, a schema description or a docs page
   that says what the code does, find the code that implements it and run
   that code against what the sentence now says. Some tests hold a page to
   the schema, as `tests/test_build_provenance_depth_doc.py` does for three
   pages, or run its code blocks, as `tests/test_docs_quickstart.py` does.
   Unless one holds yours, nothing runs the sentence. If nothing implements
   it, say so in the description.

6. For a check the change adds or touches, say what it reports when it
   cannot decide. The library has two answers, each documented where it is
   used, and one function can give both: the profile, trust-anchoring and
   freshness checks of `sign.verify_record` fail closed, while its revocation
   result is a value of its own, with the cause where there is one,
   `unverified_for_revocation` or `no_check_performed`, as a citation's
   `unresolvable` or `not_attempted` are. Say which one the change gives, and
   point at the test that pins it. Then name a class of input your tests did
   not feed. `tools/sweep_public_surface.py` prints what each public parameter
   accepts and is the place to start.

7. A check that has never been seen to fail has not been verified. The
   mutation runner for the conformance modules,
   `conformance/measurement/scripts/mutate_modules.py`, refuses to report on
   a baseline that is not green or on a rewrite that changed nothing, and
   purges caches before every run. A check you write yourself needs the
   same: see it fail once before you cite it.

8. Keep reading until a read changes nothing. Then the read by someone who
   has seen none of your work, which "Before a pull request is reviewed"
   asks for. Give them the repository at the commit, the diff, the
   description and the sources it cites, and nothing of yours: notes and
   conclusions handed to a reader come back as agreement. Ask for the
   strongest reply a reviewer could make to each claim, every sentence that
   is false, imprecise or wider than what was measured, and what a reviewer
   would attack first. What comes back is a set of claims: re-run any
   measurement you act on before it enters the description. Then say what
   the reader found, what you changed, and what you did not change and why.

The long form of this section, written so that an agent session can follow
it and carrying the brief for that read, is
[AGENT_CONTRIBUTING.md](https://github.com/agentrust-io/trace-spec/blob/main/AGENT_CONTRIBUTING.md).

## Pull requests that build on one another

In short: merge them from the bottom, and keep the ones above as drafts
until the one below has merged.

A piece of work is sometimes sent as several pull requests against `main`,
each branch carrying the commits of the one before it. The one that carries
another's head commit is above it. Merging the upper one first lands the
lower one's commits with it. After a squash merge they are on `main` as one
commit under the upper one's title, and the lower pull request is left open
with its work already on `main`.

The `Stack order` check fails a pull request that is above another open one
against the same base branch, unless that one's head commit is on the base
branch already, and names the one to merge first. It also fails a pull
request that shares commits the base branch lacks with an open one of a
lower number when neither carries the other's head commit. That is what a
stack looks like after the one below is pushed to, amended or rebased. The
commits cannot say which of the two is below, so the check takes the lower
number to be below and fails only the higher. A commit that is amended,
rebased or cherry-picked counts as the same commit while its author email,
subject and author date, to the second and whatever its time zone, are
unchanged, unless the base branch has a copy of it already. So two commits
with the same author email, author date to the second and subject count as
one even where their changes differ: two pull requests with such commits are
read as sharing one, as above, and such a commit on the base branch makes
one they share look as if it had landed. It passes a draft, because a draft
cannot be merged, and says what the draft carries. It compares commits and
not changes: a branch that carries another pull request's changes in commits
with another author email, author date or subject, as a squash makes them,
is not seen as above it.

If you send work this way:

1. Open them from the bottom up, and every one above the first as a draft.
   A draft can still be reviewed. Say in each description where it sits and
   which commits are its own, since its diff shows the ones below as well.

2. When the one below gets new commits, bring yours up to date with it.
   `git rebase --onto LOWER_BRANCH LOWER_HEAD`, where `LOWER_HEAD` is the
   commit your own commits start from, puts them on its new head. Push
   review fixes to the one below as new commits where you can: an amend that
   changes a commit's subject or author email, or resets its date, makes a
   commit the check cannot match, and the ones above are not held until they
   are rebased.

3. When the one below has merged, bring your branch up to date with `main`
   and mark the pull request ready. After a squash merge the branch as it is
   can conflict with `main`, and so can a plain rebase, because the commits
   below are on `main` as one new commit. `git rebase --onto origin/main
   LOWER_HEAD`, with `LOWER_HEAD` as in step 2, keeps only your own commits,
   after a squash or a rebase merge alike. After a merge commit the commits
   below are on `main` as they are, and nothing needs rebasing. A rebase is
   a push, and under this repository's rules a push dismisses the approvals
   the pull request had.

A Maintainer merging such a set takes the lowest open pull request first.

The check runs when the pull request is opened, pushed to, reopened, marked
ready or made a draft, and when someone re-runs the job. Nothing else runs
it: not the pull request below merging, and not a change to any other pull
request. Each run reads the open pull requests and the base branch as they
then are, so a pull request keeps its last result until the next of those
events or a re-run of the job. GitHub can hold the run on a pull request from a
first-time contributor, or from any outside contributor if the repository is set
so, until someone with write access approves it, as it can the run of any
workflow here that runs on `pull_request`; until then the pull request has no
result.

Whether a failing check stops a merge is set by the ruleset on `main`, which no
file here lists. This lists the checks a merge into `main` waits for:

```bash
gh api repos/agentrust-io/trace-spec/rules/branches/main \
  --jq '.[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context'
```

## Using AI to contribute

Use agents. A lot of this was built with them and saying otherwise would be dishonest.

The rule is that you have to understand what you submit. If you cannot explain what your change does and how it interacts with the rest of the system, with the agent closed, do not open the pull request. Reviewing a change nobody can explain costs more than writing it did, and it becomes someone else's problem the moment it merges.

That is a rule about understanding, not about tooling.

## DCO sign-off

All commits must include a Developer Certificate of Origin sign-off:

```
git commit -s -m "fix: clarify runtime measurement format"
```

This adds `Signed-off-by: Your Name <you@example.com>`. PRs without DCO sign-off will not be merged.

## Types of contribution

### Spec changes (normative text)

These are changes to the rules every TRACE implementation has to follow, so they carry the most weight and the most process. Changes to `spec/trace-v0.2.md` that affect what implementations must do. Normative text is any statement using an RFC 2119 keyword in uppercase: what a conformant implementation MUST, SHOULD or MAY do. A normative change binds every implementation of TRACE, including implementations whose authors are not in the discussion.

**Anyone may propose a Normative Change, however only Normative Contributions with an organizational sponsor willing to implement and maintain that element in the specification will be accepted.**

The sponsor is an organization that implements TRACE, or produces the attestation platform the change concerns, and is willing to be named as accountable for the requirement in the PR. In practice that has meant silicon and cloud attestation vendors, platform and framework implementers, and standards bodies carrying the work forward. Reviewers confirm the sponsorship, not the individual's competence.

The reason is maintenance cost, not merit. A MUST is a promise the project keeps for every future version. Evaluating whether it can be implemented, at what cost, across which platforms, needs an organization that will actually implement it and answer for it later.

Steps for a normative contribution:

1. Open a GitHub issue using the **Spec change proposal** template. Describe the problem, the proposed change, and the spec section affected. Proposals are evaluated on the technical argument alone, sponsored or not.
2. Allow a minimum 5 business days for comment. Breaking changes, including anything touching wire format, cryptographic algorithms, or Trust Record required fields, carry a minimum 30-day comment period. See [Backward compatibility](GOVERNANCE.md#backward-compatibility) for the conditions under which a breaking change is considered at all.
3. Name the sponsoring organization in the PR. If a proposal is accepted without a sponsor, a Maintainer may sponsor and carry the PR, and the proposer is credited in the `CHANGELOG.md` entry. A normative PR opened without a sponsor is not rejected on that basis: reviewers will say so on the PR and either identify a sponsor or convert it to an informative change.
4. Submit the PR. Mark changed normative text with an HTML comment: `<!-- CHANGED: #NNN - description -->`.
5. Put the `CHANGELOG.md` entry you propose in the pull request description under `## Changelog entry`, one bullet in the file's style, and do not edit `CHANGELOG.md` itself. The merging Maintainer writes the entry under `[Unreleased]` on `main` at merge, crediting the author, so open pull requests never conflict on the one file they would all touch. A pull request that has to carry the file, a release for instance, is labelled `changelog` by a Maintainer, and the `Changelog guard` check passes it on that label.
6. Breaking changes require Project Lead approval and an explicit backward-compatibility statement naming what breaks and what implementers must do.

**No sponsor is required for** editorial changes, examples, conformance tests, tooling, schema changes tracking an already-merged spec change, and informative additions such as crosswalks and mappings to external schemas. Informative text carries no RFC 2119 keywords and binds no implementation, so it is the right home for a mapping that is still settling. Most contributions are in this set.

### Schema changes (schema/trace-claim.json)

Schema changes must track normative spec changes. A schema PR without a corresponding spec PR (or reference to a merged one) will not be merged.

### Example additions

New hardware provider examples in `examples/` are welcome. Follow the existing format: real field names, truncated digests with `...` suffix, a `_comment` field explaining the hardware platform.

### Editorial changes

Typos, broken links, and clarity improvements can go straight to a PR without a prior issue.

## Vendor profile annexes

TRACE will publish vendor-co-authored claim-mapping annexes (§4.4 of the spec) as informative companions to v1.0. If you represent a silicon or cloud attestation vendor and want to author the annex for your platform, open an issue with the `vendor-annex` label.

## Review timeline

Comment periods are minimums. The project takes as much time as it needs to reach a consensus decision.

- Non-breaking spec changes: a minimum 5 business days for comment
- Breaking or wire-format changes: a minimum 30-day comment period + Project Lead sign-off

Maintainer response targets are commitments to you, not minimums. Ping the PR if one is missed.

- Editorial PRs: reviewed within 3 business days
- Spec change PRs: reviewed within 7 business days

## Style

- Normative requirements use RFC 2119 keywords (MUST, SHOULD, MAY) in uppercase.
- Non-normative text does not use uppercase RFC 2119 keywords.
- Field names in `code` formatting.
- Diagrams in ASCII (no binary image files in the spec directory).

## License

Anyone who submits a PR, files an issue, or participates in discussion on the repository is a Contributor bound by the license terms.

Specification contributions are made under the [Community Specification License 1.0](Governance/COMMUNITY-SPECIFICATION-LICENSE.md) and the [Community Specification Contributor License Agreement](Governance/CLA.md). Source-code contributions are made under Apache License 2.0. Documentation contributions other than specification text are made under CC BY 4.0. You keep the copyright in your contributions: no contributor is asked to assign copyright to the project. See [LICENSE](https://github.com/agentrust-io/trace-spec/blob/main/LICENSE), the [license map](Governance/License.md), and [General Project Policies](GOVERNANCE.md#general-project-policies).
