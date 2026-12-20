"""Depth-separating vectors for `build_provenance` verification (#50).

§3.3 step 7 requires that "SLSA provenance resolves to a trusted builder" without saying
how far a verifier walks. Three stopping points are all conformant today, and they are
the `build_provenance.provenance_depth` values:

1. **`surface`**: `build_provenance.digest` matches the artifact, `builder` is trusted.
2. **`builder`**: also resolve `provenance_uri` and check the attestation binds to
   that digest and names that builder.
3. **`transitive`**: also walk `resolvedDependencies` to a publisher attestation
   per build input.

Two outcomes are kept apart, because they are the same event only if you never fetched
the evidence. Evidence that **does not resolve**: no `provenance_uri`, a URI that 404s,
an input with no publisher attestation: leaves the check unrun, so the verifier records
the depth it did reach and says which evidence was missing. Evidence that **resolves and
contradicts** the record: an attestation naming another subject or another builder, an
input signed under an untrusted issuer: is a rejection, and no shallower reading of the
same record makes it go away. `verify` returns both: `unresolved` caps `verified_depth`,
`failures` sets the outcome.

A vector that all three depths reject separates nothing: it is satisfied by any verifier
strict enough to reject it, whatever depth it stopped at. The set here is the other kind
: each vector passes the depth below with nothing to report, and the depth named in its
filename is the first one that says something: a rejection, or a recorded depth lower
than the one it attempted. Either way a verifier's stopping point is observable from its
own output, which is the property the set exists for.

Two vectors have nothing wrong with them: `01-all-depths-accept`, and `14`, which is `05`
under a context that trusts its issuer. They are the only ones that ask a verifier to
complete `transitive` and report nothing.

Scope. Every vector assumes signature verification already succeeded: a bad signature
rejects at every depth, so it cannot separate depths, and it is the case implementers
write first. What varies here is *binding*: subject, builder identity, and per-input
publisher, which is where a shallower verifier silently accepts. The cases an
implementer writes naturally (no `provenance_uri`, a URI that does not resolve) are
exercised by mutating the accepting control rather than by fixtures, so the fixture set
stays the non-obvious ones.

The vectors are informative. They are not TRACE Trust Records and are not validated
against `schema/trace-claim.json`; `build_provenance` appears as the record fragment
under verification, alongside the evidence a verifier would have fetched.
"""

from __future__ import annotations

import copy
import itertools
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

FIXTURE_DIR = Path(__file__).parent.parent / "examples" / "build-provenance-depth"

# Ordered shallowest first, on the `build_provenance.provenance_depth` wire values.
# Depths stack: a verifier at depth N runs every check at depths 0..N, so a failure
# found shallow is still a failure deep.
DEPTHS: tuple[str, ...] = ("surface", "builder", "transitive")
DEPTH_INDEX = {depth: index for index, depth in enumerate(DEPTHS)}

# What a fired rule does to the appraisal. The two are disjoint, and what separates
# them is whether the evidence resolved, not how serious the finding is.
FAILS = "fails"  # evidence resolved and contradicts the record
DOWNGRADES = "downgrades"  # evidence did not resolve, so the check could not run


@dataclass(frozen=True)
class Rule:
    """One check, owned by the shallowest depth that can run it.

    ``check`` returns True when the defect is present: i.e. when the code is emitted.

    ``effect`` separates the two things a defect can mean. A rule that ``FAILS`` has
    evidence in hand that contradicts the record, and no shallower reading makes that
    go away. A rule that ``DOWNGRADES`` never got its evidence: the verifier caps
    `provenance_depth_verified` at the depth below and stands on what it did check.
    """

    code: str
    depth: str
    effect: str
    check: Callable[[dict[str, Any]], bool] = field(compare=False)


def _digest_parts(digest: str) -> tuple[str, str]:
    algorithm, hexadecimal = digest.split(":", 1)
    return algorithm, hexadecimal


def _attestation(vector: dict[str, Any]) -> dict[str, Any] | None:
    """The SLSA statement `provenance_uri` resolves to, or None if it does not resolve."""
    uri = vector["build_provenance"].get("provenance_uri")
    if uri is None:
        return None
    entry = vector["context"]["attestations"].get(uri)
    if entry is None:
        return None
    statement: dict[str, Any] = entry["statement"]
    return statement


def _resolved_dependencies(vector: dict[str, Any]) -> list[dict[str, Any]]:
    statement = _attestation(vector)
    if statement is None:
        return []
    build_definition = statement.get("predicate", {}).get("buildDefinition", {})
    dependencies: list[dict[str, Any]] = build_definition.get("resolvedDependencies", [])
    return dependencies


# -- surface -----------------------------------------------------------------------


def _artifact_digest_mismatch(vector: dict[str, Any]) -> bool:
    return bool(vector["build_provenance"].get("digest") != vector["context"]["artifact_digest"])


def _builder_untrusted(vector: dict[str, Any]) -> bool:
    builder = vector["build_provenance"].get("builder")
    return builder is None or builder not in vector["context"]["trusted_builders"]


# -- builder ----------------------------------------------------------------------


def _provenance_uri_missing(vector: dict[str, Any]) -> bool:
    return vector["build_provenance"].get("provenance_uri") is None


def _attestation_unresolvable(vector: dict[str, Any]) -> bool:
    uri = vector["build_provenance"].get("provenance_uri")
    return uri is not None and uri not in vector["context"]["attestations"]


def _attestation_subject_mismatch(vector: dict[str, Any]) -> bool:
    statement = _attestation(vector)
    if statement is None:
        return False  # absence is reported by the rule that owns it, once
    algorithm, wanted = _digest_parts(vector["build_provenance"]["digest"])
    subjects = statement.get("subject", [])
    return not any(entry.get("digest", {}).get(algorithm) == wanted for entry in subjects)


def _attestation_builder_mismatch(vector: dict[str, Any]) -> bool:
    statement = _attestation(vector)
    if statement is None:
        return False
    run_details = statement.get("predicate", {}).get("runDetails", {})
    attested_builder = run_details.get("builder", {}).get("id")
    return bool(attested_builder != vector["build_provenance"].get("builder"))


# -- transitive -------------------------------------------------------------------


def _resolved_dependencies_absent(vector: dict[str, Any]) -> bool:
    if _attestation(vector) is None:
        return False
    return not _resolved_dependencies(vector)


def _dependency_attestation_missing(vector: dict[str, Any]) -> bool:
    attested = vector["context"]["dependency_attestations"]
    return any(dependency["uri"] not in attested for dependency in _resolved_dependencies(vector))


def _dependency_publisher_untrusted(vector: dict[str, Any]) -> bool:
    attested = vector["context"]["dependency_attestations"]
    trusted = vector["context"]["trusted_publisher_issuers"]
    for dependency in _resolved_dependencies(vector):
        attestation = attested.get(dependency["uri"])
        if attestation is None:
            continue  # reported by _dependency_attestation_missing
        if attestation.get("verified_identity", {}).get("issuer") not in trusted:
            return True
    return False


RULES: tuple[Rule, ...] = (
    Rule("artifact_digest_mismatch", "surface", FAILS, _artifact_digest_mismatch),
    Rule("builder_untrusted", "surface", FAILS, _builder_untrusted),
    Rule("provenance_uri_missing", "builder", DOWNGRADES, _provenance_uri_missing),
    Rule("attestation_unresolvable", "builder", DOWNGRADES, _attestation_unresolvable),
    Rule("attestation_subject_mismatch", "builder", FAILS, _attestation_subject_mismatch),
    Rule("attestation_builder_mismatch", "builder", FAILS, _attestation_builder_mismatch),
    Rule("resolved_dependencies_absent", "transitive", DOWNGRADES, _resolved_dependencies_absent),
    Rule(
        "dependency_attestation_missing", "transitive", DOWNGRADES, _dependency_attestation_missing
    ),
    Rule("dependency_publisher_untrusted", "transitive", FAILS, _dependency_publisher_untrusted),
)

RULE_CODES = frozenset(rule.code for rule in RULES)

# Rules with no fixture of their own: they reject the record a verifier would write a
# test for unprompted, so they are exercised by mutating the accepting control instead.
# test_no_rule_is_exercised_only_by_declaration keeps this list from absorbing a rule
# whose fixture was later deleted or renamed away.
EXERCISED_BY_MUTATION = frozenset(
    {
        "artifact_digest_mismatch",
        "builder_untrusted",
        "provenance_uri_missing",
        "attestation_unresolvable",
    }
)


def verify(vector: dict[str, Any], depth: str, rules: Sequence[Rule] = RULES) -> dict[str, Any]:
    """Verify at `depth`, running every rule owned by that depth or a shallower one.

    `depth` is what the verifier attempts. `verified_depth` is what it reached, which is
    the value belonging in `appraisal.provenance_depth_verified`: never deeper than the
    attempt, and capped one level below any depth whose evidence did not resolve.
    """
    limit = DEPTH_INDEX[depth]
    fired = [rule for rule in rules if DEPTH_INDEX[rule.depth] <= limit and rule.check(vector)]
    failures = [rule.code for rule in fired if rule.effect == FAILS]
    unresolved = [rule.code for rule in fired if rule.effect == DOWNGRADES]
    reached = min(
        [limit] + [DEPTH_INDEX[rule.depth] - 1 for rule in fired if rule.effect == DOWNGRADES]
    )
    return {
        "outcome": "reject" if failures else "accept",
        "verified_depth": DEPTHS[reached],
        "failures": failures,
        "unresolved": unresolved,
    }


def _load(path: Path) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return payload


FIXTURE_PATHS = sorted(FIXTURE_DIR.glob("*.json"))
FIXTURES = [(path.stem, _load(path)) for path in FIXTURE_PATHS]
CONTROL = _load(FIXTURE_DIR / "01-all-depths-accept.json")


def test_fixture_set_is_complete() -> None:
    assert [path.name for path in FIXTURE_PATHS] == [
        "01-all-depths-accept.json",
        "02-surface-accepts-attestation-subject-mismatch.json",
        "03-surface-accepts-attestation-builder-mismatch.json",
        "04-builder-accepts-dependency-unattested.json",
        "05-builder-accepts-dependency-publisher-untrusted.json",
        "06-builder-accepts-resolved-dependencies-absent.json",
        "07-builder-accepts-resolved-dependencies-empty.json",
        "08-builder-accepts-last-dependency-unattested.json",
        "09-builder-accepts-last-dependency-publisher-untrusted.json",
        "10-builder-accepts-middle-dependency-unattested.json",
        "11-builder-accepts-middle-dependency-publisher-untrusted.json",
        "12-builder-accepts-dependency-unattested-then-publisher-untrusted.json",
        "13-builder-accepts-dependency-publisher-untrusted-then-unattested.json",
        "14-all-depths-accept-publisher-issuer-in-trusted-set.json",
    ]


@pytest.mark.parametrize("name,vector", FIXTURES, ids=[name for name, _ in FIXTURES])
def test_vector_matches_expected_verdict_at_every_depth(name: str, vector: dict[str, Any]) -> None:
    for depth in DEPTHS:
        assert verify(vector, depth) == vector["expected"][depth], f"{name} at {depth}"


def test_control_accepts_at_every_depth() -> None:
    """The floor. `01` is accepted at every depth, and it and `14` are the only vectors
    that ask a verifier to complete `transitive` and report nothing."""
    for depth in DEPTHS:
        assert verify(CONTROL, depth)["outcome"] == "accept"


def _sha384_control(*, subject_sha384: str) -> dict[str, Any]:
    vector = copy.deepcopy(CONTROL)
    hexadecimal = "a" * 96
    digest = "sha384:" + hexadecimal
    vector["build_provenance"]["digest"] = digest
    vector["context"]["artifact_digest"] = digest
    statement = _attestation(vector)
    assert statement is not None
    statement["subject"][0]["digest"] = {
        "sha256": "b" * 64,
        "sha384": subject_sha384,
    }
    return vector


def test_sha384_subject_binding_selects_the_declared_algorithm() -> None:
    assert verify(_sha384_control(subject_sha384="a" * 96), "builder") == {
        "outcome": "accept",
        "verified_depth": "builder",
        "failures": [],
        "unresolved": [],
    }


def test_sha384_subject_binding_rejects_the_wrong_digest() -> None:
    assert verify(_sha384_control(subject_sha384="c" * 96), "builder") == {
        "outcome": "reject",
        "verified_depth": "builder",
        "failures": ["attestation_subject_mismatch"],
        "unresolved": [],
    }


def _mislabelled_control() -> dict[str, Any]:
    """Record declares sha384:X; the subject carries the same hex under `sha256`."""
    vector = copy.deepcopy(CONTROL)
    hexadecimal = "a" * 96
    digest = "sha384:" + hexadecimal
    vector["build_provenance"]["digest"] = digest
    vector["context"]["artifact_digest"] = digest
    statement = _attestation(vector)
    assert statement is not None
    statement["subject"][0]["digest"] = {"sha256": hexadecimal}
    return vector


def test_a_hex_declared_under_another_algorithm_does_not_bind() -> None:
    assert verify(_mislabelled_control(), "builder")["failures"] == [
        "attestation_subject_mismatch"
    ]


@pytest.mark.parametrize("name,vector", FIXTURES, ids=[name for name, _ in FIXTURES])
def test_verdicts_are_monotone_over_depth(name: str, vector: dict[str, Any]) -> None:
    """A deeper verifier never accepts what a shallower one rejected."""
    rejected = False
    seen: set[str] = set()
    for depth in DEPTHS:
        result = verify(vector, depth)
        if rejected:
            assert result["outcome"] == "reject", f"{name} accepts at {depth} after rejecting"
        assert seen <= set(result["failures"]), f"{name} drops a failure at {depth}"
        seen = set(result["failures"])
        rejected = rejected or result["outcome"] == "reject"


@pytest.mark.parametrize("name,vector", FIXTURES, ids=[name for name, _ in FIXTURES])
def test_verified_depth_never_exceeds_the_depth_attempted(
    name: str, vector: dict[str, Any]
) -> None:
    """The rule `docs/verification.md` states and no JSON Schema can: a verifier MUST NOT
    record `provenance_depth_verified` deeper than it executed.

    The record is byte-identical whether a verifier walked the chain or claimed it did, so
    the schema cannot hold this. A conformance runner can, on its own output.
    """
    for depth in DEPTHS:
        result = verify(vector, depth)
        assert DEPTH_INDEX[result["verified_depth"]] <= DEPTH_INDEX[depth], (
            f"{name} attempted {depth} and recorded {result['verified_depth']}"
        )


@pytest.mark.parametrize("name,vector", FIXTURES, ids=[name for name, _ in FIXTURES])
def test_a_downgrade_is_never_silent(name: str, vector: dict[str, Any]) -> None:
    """Recording a shallower depth than attempted is a claim about missing evidence, so
    the evidence has to be named. A verifier that downgrades without saying which check it
    could not run is indistinguishable from one that never attempted the depth at all:
    and that is the whole failure this vector set exists to make visible."""
    for depth in DEPTHS:
        result = verify(vector, depth)
        downgraded = DEPTH_INDEX[result["verified_depth"]] < DEPTH_INDEX[depth]
        assert downgraded == bool(result["unresolved"]), (
            f"{name} at {depth}: verified {result['verified_depth']}, unresolved "
            f"{result['unresolved']}"
        )


def test_the_floor_depth_has_no_downgrading_rule() -> None:
    """There is nothing below `surface` to downgrade to, so every rule owned by it must be
    a failure. A downgrading rule there would have to record a depth that does not exist."""
    floor = DEPTHS[0]
    assert not [rule for rule in RULES if rule.depth == floor and rule.effect == DOWNGRADES]


def test_every_rule_declares_one_of_the_two_effects() -> None:
    assert {rule.effect for rule in RULES} <= {FAILS, DOWNGRADES}


BOUNDARIES = list(zip(DEPTHS[:-1], DEPTHS[1:], strict=True))


@pytest.mark.parametrize(
    "shallower,deeper", BOUNDARIES, ids=[f"{a}->{b}" for a, b in BOUNDARIES]
)
def test_each_boundary_is_separated_by_two_independent_vectors(
    shallower: str, deeper: str
) -> None:
    """Two vectors, two distinct defects, for every place a verifier can stop.

    One vector per boundary has no margin: a single implementation shortcut that happens
    to catch that one defect passes the whole boundary. Requiring two distinct codes
    means a verifier has to have implemented the depth, not one check from it.

    Separation is over everything the verifier reports, not over rejection alone. A
    vector whose deeper evidence never resolves is still separating: the shallower
    verifier reports nothing, the deeper one records a lower depth and names what it
    could not fetch. Counting rejections only would have hidden that boundary the moment
    a defect moved from `FAILS` to `DOWNGRADES`.
    """

    def reported(vector: dict[str, Any], depth: str) -> frozenset[str]:
        result = verify(vector, depth)
        return frozenset(result["failures"]) | frozenset(result["unresolved"])

    introduced = [
        reported(vector, deeper) - reported(vector, shallower)
        for _, vector in FIXTURES
        if not reported(vector, shallower) and reported(vector, deeper)
    ]
    assert len(introduced) >= 2, f"{shallower} -> {deeper} has {len(introduced)} separating vectors"
    assert len(set(introduced)) >= 2, f"{shallower} -> {deeper} separates on one defect only"


def _expected_codes(vector: dict[str, Any], depth: str) -> set[str]:
    block = vector["expected"][depth]
    return set(block["failures"]) | set(block["unresolved"])


def test_expected_codes_are_all_registered() -> None:
    for name, vector in FIXTURES:
        for depth in DEPTHS:
            unknown = _expected_codes(vector, depth) - RULE_CODES
            assert not unknown, f"{name} expects codes no rule can emit: {sorted(unknown)}"


def test_expected_codes_are_filed_under_the_effect_their_rule_declares() -> None:
    """A code cannot be expected as a failure in one fixture and an unresolved in another.
    The two lists are the wire form of the distinction; letting a code cross between them
    is how the conflict this set had with `docs/verification.md` got in."""
    effect_of = {rule.code: rule.effect for rule in RULES}
    for name, vector in FIXTURES:
        for depth in DEPTHS:
            block = vector["expected"][depth]
            for code in block["failures"]:
                assert effect_of[code] == FAILS, f"{name}: {code} is not a failure"
            for code in block["unresolved"]:
                assert effect_of[code] == DOWNGRADES, f"{name}: {code} does not downgrade"


def test_every_rule_is_exercised() -> None:
    from_fixtures = {
        code
        for _, vector in FIXTURES
        for depth in DEPTHS
        for code in _expected_codes(vector, depth)
    }
    assert from_fixtures | EXERCISED_BY_MUTATION == RULE_CODES


def test_no_rule_is_exercised_only_by_declaration() -> None:
    """A rule cannot be moved into the mutation list while a fixture still covers it, and
    a fixture cannot quietly stop covering one: the two sets have to stay disjoint."""
    from_fixtures = {
        code
        for _, vector in FIXTURES
        for depth in DEPTHS
        for code in _expected_codes(vector, depth)
    }
    assert not (from_fixtures & EXERCISED_BY_MUTATION)


FIXTURE_COVERED_CODES = RULE_CODES - EXERCISED_BY_MUTATION


@pytest.mark.parametrize("code", sorted(FIXTURE_COVERED_CODES))
def test_deleting_a_rule_changes_a_fixture_verdict(code: str) -> None:
    """Every rule is load-bearing: remove it and some fixture stops matching its expected
    verdict. A vector that no rule deletion can disturb is documentation, not a test."""
    remaining = tuple(rule for rule in RULES if rule.code != code)
    flipped = [
        name
        for name, vector in FIXTURES
        for depth in DEPTHS
        if verify(vector, depth, remaining) != vector["expected"][depth]
    ]
    assert flipped, f"no fixture notices when {code} is gone"


def _mutate(**changes: Any) -> dict[str, Any]:
    vector = copy.deepcopy(CONTROL)
    for key, value in changes.items():
        if value is None:
            vector["build_provenance"].pop(key, None)
        else:
            vector["build_provenance"][key] = value
    return vector


@pytest.mark.parametrize(
    "mutation,code,depth",
    [
        (
            {"digest": "sha256:" + "0" * 64},
            "artifact_digest_mismatch",
            "surface",
        ),
        ({"builder": "https://ci.example.org/pipelines/agent"}, "builder_untrusted", "surface"),
    ],
)
def test_contradicting_control_mutation_is_rejected(
    mutation: dict[str, Any], code: str, depth: str
) -> None:
    """Evidence in hand that contradicts the record. The verifier fetched what it needed
    and what it got says the record is wrong, so there is no honest shallower reading.

    Each mutation also has to leave the unmutated control accepting at the same depth,
    so a rule that fires on everything cannot pass this as a detection.
    """
    assert verify(CONTROL, depth)["outcome"] == "accept"
    result = verify(_mutate(**mutation), depth)
    assert result["outcome"] == "reject"
    assert code in result["failures"]


@pytest.mark.parametrize(
    "mutation,code",
    [
        ({"provenance_uri": None}, "provenance_uri_missing"),
        (
            {"provenance_uri": "https://provenance.example.org/support-agent/2.4.2.intoto.jsonl"},
            "attestation_unresolvable",
        ),
    ],
)
def test_unresolvable_control_mutation_downgrades_rather_than_rejects(
    mutation: dict[str, Any], code: str
) -> None:
    """The other half of the same control, and the pair is the point.

    Nothing about the record changed except whether its evidence can be fetched. The
    contradicting mutations above reject; these two record `surface`: the depth actually
    reached, and name the evidence that never arrived. A verifier that rejects here is
    failing a record for the state of someone else's transparency log, which is what
    `provenance_depth_verified` exists to avoid.
    """
    assert verify(CONTROL, "builder") == {
        "outcome": "accept",
        "verified_depth": "builder",
        "failures": [],
        "unresolved": [],
    }
    result = verify(_mutate(**mutation), "builder")
    assert result["outcome"] == "accept"
    assert result["verified_depth"] == "surface"
    assert result["unresolved"] == [code]
    assert result["failures"] == []


def test_surface_mutation_rejects_at_every_depth() -> None:
    """Monotonicity, from the other side: a surface defect is not outgrown by depth."""
    mutated = _mutate(digest="sha256:" + "0" * 64)
    for depth in DEPTHS:
        assert verify(mutated, depth)["outcome"] == "reject"


WALKS_THE_LIST = ("dependency_attestation_missing", "dependency_publisher_untrusted")

# The rules a verifier reads too little of the list for: both, or one of them while the
# other still reads every entry.
UNDER_READ = {
    "both": WALKS_THE_LIST,
    "dependency_attestation_missing": WALKS_THE_LIST[:1],
    "dependency_publisher_untrusted": WALKS_THE_LIST[1:],
}

Entries = list[dict[str, Any]]


def _reading_only(
    part: Callable[[Entries], Entries],
    codes: Sequence[str] = WALKS_THE_LIST,
    rules: Sequence[Rule] = RULES,
) -> tuple[Rule, ...]:
    """The rule set of a verifier whose rules in `codes` read only `part` of the list.

    `rules` is the set to weaken, so a second call gives another rule a part of its own.
    """

    def partial(check: Callable[[dict[str, Any]], bool]) -> Callable[[dict[str, Any]], bool]:
        def run(vector: dict[str, Any]) -> bool:
            dependencies = _resolved_dependencies(vector)
            if not dependencies:
                return check(vector)
            trimmed = copy.deepcopy(vector)
            statement = _attestation(trimmed)
            assert statement is not None
            build_definition = statement["predicate"]["buildDefinition"]
            build_definition["resolvedDependencies"] = part(dependencies)
            return check(trimmed)

        return run

    return tuple(
        Rule(rule.code, rule.depth, rule.effect, partial(rule.check))
        if rule.code in codes
        else rule
        for rule in rules
    )


def _told_apart_by(weakened: Sequence[Rule]) -> list[str]:
    """The vectors for which a verifier running `weakened` does not give the expected
    appraisal: the whole of it, as `test_deleting_a_rule_changes_a_fixture_verdict`
    compares it. A reader of part of the list can differ from a full reader in
    `verified_depth` and `unresolved` alone, with the same `outcome`."""
    return [
        name
        for name, vector in FIXTURES
        if any(verify(vector, depth, weakened) != vector["expected"][depth] for depth in DEPTHS)
    ]


def test_the_partial_reader_is_told_apart_by_what_it_does_not_read_and_nothing_else() -> None:
    """The two ends of `_reading_only`, which the tests below use to build a reader of
    part of the list. Reading the whole list through it changes no appraisal, so a
    difference they find comes from the part left out. Reading none of it changes the
    appraisal of each vector that expects a code from a rule that walks the list, and of
    no other."""
    assert _told_apart_by(_reading_only(lambda dependencies: dependencies)) == []
    assert _told_apart_by(_reading_only(lambda dependencies: [])) == [
        name
        for name, vector in FIXTURES
        if set(WALKS_THE_LIST) & _expected_codes(vector, "transitive")
    ]


@pytest.mark.parametrize("under_read", sorted(UNDER_READ))
@pytest.mark.parametrize("count", [1, 2])
def test_a_verifier_that_stops_early_in_the_dependency_list_is_caught(
    count: int, under_read: str
) -> None:
    """Distinct failure codes are not enough on their own.

    `test_each_boundary_is_separated_by_two_independent_vectors` asks that the two
    vectors introduce different codes. A verifier can run every dependency check and
    still be wrong by running them over too few dependencies, and that defeats distinct
    codes without emitting one: every check is implemented, so no code is missing.

    That verifier is caught when the appraisal it gives for some vector is not the
    expected one. A defect inside the part of the list it reads cannot do that, because
    it reports the defect as a full reader does. So a verifier that stops early is
    caught only by a vector whose defect comes after the point where it stops. `04` and
    `05` put their defective input first. `08` and `09` are `04` and `05` with it last,
    and `12` and `13` carry a defective input last as well.

    This test once counted a vector as catching the verifier when the verifier still
    rejected it. Rejection is what the vector expects, so it counted the vectors that
    verifier passes. It was green with both defective inputs first, where a verifier
    reading one dependency of three gave the expected appraisal of every vector.

    The three tests that follow the mirror of this one are about the readers this one
    and its mirror leave out: one that skips a position between the ends, one that stops
    at the first defective input, and one that chooses what to read by which input it is.
    """
    weakened = _reading_only(lambda dependencies: dependencies[:count], UNDER_READ[under_read])
    assert _told_apart_by(weakened), (
        f"a verifier reading only the first {count} of resolvedDependencies, for "
        f"{under_read}, gives the expected appraisal of every vector"
    )


@pytest.mark.parametrize("under_read", sorted(UNDER_READ))
@pytest.mark.parametrize("count", [1, 2])
def test_a_verifier_that_starts_late_in_the_dependency_list_is_caught(
    count: int, under_read: str
) -> None:
    """The mirror of the test above: a verifier that reads only the end of the list is
    caught only by a vector whose defect comes before the point where it starts.

    Both dependency vectors once placed their defect last (#166), and a verifier that
    read only the last dependency of three gave the expected appraisal of both. `04` and
    `05` now place it first, and this test keeps one of each there.
    """
    weakened = _reading_only(lambda dependencies: dependencies[-count:], UNDER_READ[under_read])
    assert _told_apart_by(weakened), (
        f"a verifier reading only the last {count} of resolvedDependencies, for "
        f"{under_read}, gives the expected appraisal of every vector"
    )


LONGEST_LIST = 3
EVERY_POSITION = tuple(range(LONGEST_LIST))


def test_a_reader_that_skips_a_position_is_told_apart() -> None:
    """The two tests above, for every reader that chooses by position.

    No list here is longer than three, so such a reader keeps some of three positions.
    Each of the two rules has eight ways to do that, and one of the 64 pairs reads
    everything. The set tells the other 63 apart: `04` and `05` carry their defective
    input first, `10` and `11` second and `08` and `09` last, and `12` and `13` carry one
    second and one last.

    Not counted, because no list here is long enough to count it on: a verifier that
    reads only the first three or more inputs of a longer list, or only the last three
    or more. No finite set of vectors catches every such verifier.
    """
    longest = max(len(_resolved_dependencies(vector)) for _, vector in FIXTURES)
    assert longest == LONGEST_LIST, (
        f"the longest resolvedDependencies list is now {longest} entries, not {LONGEST_LIST}.\n"
        "This test counts readers by position over a list of three. Count them over the\n"
        "longer list, then bring LONGEST_LIST and the README's section on position up to date."
    )

    def keeping(positions: Sequence[int]) -> Callable[[Entries], Entries]:
        return lambda dependencies: [
            entry for index, entry in enumerate(dependencies) if index in positions
        ]

    parts = [
        kept
        for size in range(LONGEST_LIST + 1)
        for kept in itertools.combinations(range(LONGEST_LIST), size)
    ]
    passes = [
        (first, second)
        for first, second in itertools.product(parts, repeat=2)
        if not _told_apart_by(
            _reading_only(
                keeping(second),
                WALKS_THE_LIST[1:],
                _reading_only(keeping(first), WALKS_THE_LIST[:1]),
            )
        )
    ]
    # The pair that reads everything is the control. It has to pass, and it alone.
    assert passes == [(EVERY_POSITION, EVERY_POSITION)], (
        "a reader that skips a position gives the expected appraisal of every vector.\n"
        f"The positions read, for each of {WALKS_THE_LIST}:\n"
        + "".join(f"  {pair}\n" for pair in passes if pair != (EVERY_POSITION, EVERY_POSITION))
        + "A vector that caught it has gone or changed."
    )
    assert len(parts) ** 2 - len(passes) == 63


UNATTESTED_THEN_UNTRUSTED = "12-builder-accepts-dependency-unattested-then-publisher-untrusted"
UNTRUSTED_THEN_UNATTESTED = "13-builder-accepts-dependency-publisher-untrusted-then-unattested"


def test_a_verifier_that_stops_at_the_first_defective_input_is_told_apart() -> None:
    """Not a matter of position: a verifier can walk the list in order and stop at the
    first input a rule objects to.

    Where a list has one defective input it reads that input, wherever it sits, and
    reports it as a full reader does. It is wrong only on a list with two defective
    inputs that different rules object to. `12` has an unattested input and then an
    untrusted-issuer one, and `13` has them the other way round.

    Three such verifiers are told apart here. In the first, both rules stop at the first
    input either objects to, and each of the two vectors catches it. In the other two
    only one rule stops, at the other's finding: `dependency_publisher_untrusted` at the
    first input with no attestation, which is its `continue` written as `break`, and
    `dependency_attestation_missing` at the first input under an untrusted issuer. Each
    of those is caught by one of the two vectors and gives the expected appraisal of
    the other, which is why the set has both orders.
    """
    by_code = {rule.code: rule for rule in RULES}
    by_name = dict(FIXTURES)
    missing, untrusted = WALKS_THE_LIST

    def stopping(codes: Sequence[str], at: Sequence[str]) -> tuple[Rule, ...]:
        """The rules in `codes` read the list up to the first input a rule in `at` objects to."""
        finders = [by_code[code] for code in at]

        def up_to_the_first_finding(
            check: Callable[[dict[str, Any]], bool],
        ) -> Callable[[dict[str, Any]], bool]:
            def run(vector: dict[str, Any]) -> bool:
                dependencies = _resolved_dependencies(vector)
                for stop in range(1, len(dependencies)):
                    head = copy.deepcopy(vector)
                    statement = _attestation(head)
                    assert statement is not None
                    build_definition = statement["predicate"]["buildDefinition"]
                    build_definition["resolvedDependencies"] = dependencies[:stop]
                    if any(rule.check(head) for rule in finders):
                        return check(head)
                return check(vector)

            return run

        return tuple(
            Rule(rule.code, rule.depth, rule.effect, up_to_the_first_finding(rule.check))
            if rule.code in codes
            else rule
            for rule in RULES
        )

    both_stop = stopping(WALKS_THE_LIST, WALKS_THE_LIST)
    untrusted_stops = stopping([untrusted], [missing])
    missing_stops = stopping([missing], [untrusted])
    stoppers = {
        f"{untrusted} stops at the first input with no attestation": untrusted_stops,
        f"{missing} stops at the first input under an untrusted issuer": missing_stops,
        "both rules stop at the first input either objects to": both_stop,
    }
    for name, weakened in stoppers.items():
        assert _told_apart_by(weakened), (
            f"a verifier in which {name} gives the expected appraisal of every vector"
        )

    # Why the set has both orders. Each of the two vectors catches the verifier that
    # stops at its first defective input, and neither catches the one that stops at
    # the other's. Both catch the one in which both rules stop.
    assert UNATTESTED_THEN_UNTRUSTED in _told_apart_by(untrusted_stops)
    assert UNTRUSTED_THEN_UNATTESTED not in _told_apart_by(untrusted_stops)
    assert UNTRUSTED_THEN_UNATTESTED in _told_apart_by(missing_stops)
    assert UNATTESTED_THEN_UNTRUSTED not in _told_apart_by(missing_stops)
    assert {UNATTESTED_THEN_UNTRUSTED, UNTRUSTED_THEN_UNATTESTED} <= set(_told_apart_by(both_stop))

    # With the unattested input first, a verifier that stops there downgrades and accepts
    # a record the full reader rejects.
    for weakened in (both_stop, untrusted_stops):
        escaped = verify(by_name[UNATTESTED_THEN_UNTRUSTED], "transitive", weakened)
        assert (escaped["outcome"], escaped["verified_depth"]) == ("accept", "builder")
    # With the untrusted-issuer input first, one that stops there still rejects. What it
    # loses is the input it never reached.
    for weakened in (both_stop, missing_stops):
        cut_short = verify(by_name[UNTRUSTED_THEN_UNATTESTED], "transitive", weakened)
        assert cut_short == {
            "outcome": "reject",
            "verified_depth": "transitive",
            "failures": [untrusted],
            "unresolved": [],
        }


def test_a_reader_that_chooses_by_input_is_told_apart() -> None:
    """The same for a reader that chooses what to read by which input it is, and not by
    where the input sits.

    A verifier can filter the list, by package type for one, or sort it before it stops.
    `04`, `05` and the four vectors that move their defective input all make the same
    input defective, the one the accepting control does not have, and a verifier that
    read that input alone gave the expected appraisal of every one of them. `12` and
    `13` make each of the other two inputs defective, once for each rule. So of the
    readers in which each rule keeps some of the set's distinct inputs, chosen by name,
    the only one that gives every expected appraisal keeps every input for both rules.

    Every vector with a defective input lists the same three inputs. On such a list a
    choice by package type, or by rank after sorting, is a choice by name, whatever
    order the three come in, so this covers those readers too.
    """
    inputs = list(
        dict.fromkeys(
            entry["uri"] for _, vector in FIXTURES for entry in _resolved_dependencies(vector)
        )
    )

    def keeping(uris: Sequence[str]) -> Callable[[Entries], Entries]:
        return lambda dependencies: [entry for entry in dependencies if entry["uri"] in uris]

    parts = [
        kept for size in range(len(inputs) + 1) for kept in itertools.combinations(inputs, size)
    ]
    pairs = list(itertools.product(parts, repeat=2))
    passes = [
        (first, second)
        for first, second in pairs
        if not _told_apart_by(
            _reading_only(
                keeping(second),
                WALKS_THE_LIST[1:],
                _reading_only(keeping(first), WALKS_THE_LIST[:1]),
            )
        )
    ]
    # The last pair reads every input. It is the control. It has to pass, and it alone.
    assert pairs[-1] == (tuple(inputs), tuple(inputs))
    assert passes == [pairs[-1]], (
        "a reader that leaves out an input gives the expected appraisal of every vector.\n"
        f"The inputs read, for each of {WALKS_THE_LIST}:\n"
        + "".join(f"  {pair}\n" for pair in passes if pair != pairs[-1])
        + "A vector that made one of the inputs it leaves out defective has gone or changed,\n"
        "or a vector has brought in an input that no vector makes defective."
    )

    with_a_defective_input = [
        name
        for name, vector in FIXTURES
        if set(WALKS_THE_LIST) & _expected_codes(vector, "transitive")
    ]
    assert with_a_defective_input
    by_name = dict(FIXTURES)
    for name in with_a_defective_input:
        listed = sorted(entry["uri"] for entry in _resolved_dependencies(by_name[name]))
        assert listed == sorted(inputs), (
            f"{name} has a defective input and does not list the inputs the others list.\n"
            "The last paragraph of this test's docstring rests on their listing the same ones."
        )


UNTRUSTED_BY_THE_CONTEXT = "05-builder-accepts-dependency-publisher-untrusted"
TRUSTED_BY_THE_CONTEXT = "14-all-depths-accept-publisher-issuer-in-trusted-set"


def test_a_verifier_with_a_list_of_issuers_of_its_own_is_told_apart() -> None:
    """Which issuers are trusted is the context's to say, in `trusted_publisher_issuers`.

    In `01` to `13` the context trusts the same one issuer, and every attestation the
    publisher rule objects to was signed under the same other one. A verifier that
    trusts that one issuer, or refuses that other one, by a list of its own gives the
    expected appraisal of all thirteen. `14` is `05` under a context that also trusts
    the issuer `05` rejects: the evidence is the same, and at `transitive` one is
    rejected and the other accepted. A verifier that does not read the context's list
    cannot give both.
    """

    def with_a_list_of_its_own(own: Sequence[str]) -> tuple[Rule, ...]:
        def fixed(check: Callable[[dict[str, Any]], bool]) -> Callable[[dict[str, Any]], bool]:
            def run(vector: dict[str, Any]) -> bool:
                configured = copy.deepcopy(vector)
                configured["context"]["trusted_publisher_issuers"] = list(own)
                return check(configured)

            return run

        return tuple(
            Rule(rule.code, rule.depth, rule.effect, fixed(rule.check))
            if rule.code == "dependency_publisher_untrusted"
            else rule
            for rule in RULES
        )

    # Every list such a verifier could hold of the issuers these vectors name.
    named = sorted(
        {
            issuer
            for _, vector in FIXTURES
            for issuer in [
                *vector["context"]["trusted_publisher_issuers"],
                *(
                    attestation["verified_identity"]["issuer"]
                    for attestation in vector["context"]["dependency_attestations"].values()
                ),
            ]
        }
    )
    assert len(named) == 2
    for size in range(len(named) + 1):
        for own in itertools.combinations(named, size):
            assert _told_apart_by(with_a_list_of_its_own(own)), (
                f"a verifier that trusts {list(own)} whatever the context says gives the "
                "expected appraisal of every vector"
            )

    # The control for the wrapper: given each vector's own list it is the full reader.
    restored = [
        name
        for name, vector in FIXTURES
        if any(
            verify(
                vector,
                depth,
                with_a_list_of_its_own(vector["context"]["trusted_publisher_issuers"]),
            )
            != vector["expected"][depth]
            for depth in DEPTHS
        )
    ]
    assert restored == []

    by_name = dict(FIXTURES)
    refused = by_name[UNTRUSTED_BY_THE_CONTEXT]
    trusted = copy.deepcopy(by_name[TRUSTED_BY_THE_CONTEXT])
    assert refused["expected"]["transitive"]["outcome"] == "reject"
    assert trusted["expected"] == CONTROL["expected"]

    # The verifier that trusts only the issuer the other contexts trust is the full
    # reader on every one of them. `14` is the vector that catches it.
    usual = refused["context"]["trusted_publisher_issuers"]
    assert TRUSTED_BY_THE_CONTEXT in _told_apart_by(with_a_list_of_its_own(usual))

    # The two differ in the trusted issuers and in nothing else a verifier reads.
    issuers = trusted["context"]["trusted_publisher_issuers"]
    assert issuers[:-1] == usual
    trusted["context"]["trusted_publisher_issuers"] = issuers[:-1]
    for key in ("name", "description", "expected"):
        trusted[key] = refused[key]
    assert trusted == refused


# One vector, the vector that moves its defective input, and the position it moves to.
POSITION_PAIRS = [
    (
        "04-builder-accepts-dependency-unattested",
        "10-builder-accepts-middle-dependency-unattested",
        1,
    ),
    (
        "04-builder-accepts-dependency-unattested",
        "08-builder-accepts-last-dependency-unattested",
        2,
    ),
    (
        "05-builder-accepts-dependency-publisher-untrusted",
        "11-builder-accepts-middle-dependency-publisher-untrusted",
        1,
    ),
    (
        "05-builder-accepts-dependency-publisher-untrusted",
        "09-builder-accepts-last-dependency-publisher-untrusted",
        2,
    ),
]


@pytest.mark.parametrize(
    "first,moved,position",
    POSITION_PAIRS,
    ids=[
        "unattested-second",
        "unattested-last",
        "publisher-untrusted-second",
        "publisher-untrusted-last",
    ],
)
def test_a_position_pair_differs_only_in_where_the_defective_input_sits(
    first: str, moved: str, position: int
) -> None:
    """`08` to `11` add positions, not cases: each is `04` or `05` with the defective
    input moved from the front of the list, to its middle or to its back."""
    by_name = dict(FIXTURES)
    front, back = by_name[first], copy.deepcopy(by_name[moved])

    def without(vector: dict[str, Any], index: int) -> dict[str, Any]:
        shorter = copy.deepcopy(vector)
        statement = _attestation(shorter)
        assert statement is not None
        del statement["predicate"]["buildDefinition"]["resolvedDependencies"][index]
        return shorter

    def defective(vector: dict[str, Any]) -> list[int]:
        """The inputs whose removal leaves the rules that walk the list nothing to report."""
        found = []
        for index in range(len(_resolved_dependencies(vector))):
            result = verify(without(vector, index), "transitive")
            if not set(WALKS_THE_LIST) & (set(result["failures"]) | set(result["unresolved"])):
                found.append(index)
        return found

    assert defective(front) == [0]
    assert defective(back) == [position]

    front_list = _resolved_dependencies(front)
    assert len(front_list) == LONGEST_LIST
    in_place = front_list[1:]
    in_place.insert(position, front_list[0])
    assert _resolved_dependencies(back) == in_place
    statement = _attestation(back)
    assert statement is not None
    statement["predicate"]["buildDefinition"]["resolvedDependencies"] = copy.deepcopy(front_list)
    # Names and explanation describe the pair, not its evidence.
    for key in ("name", "description"):
        back[key] = front[key]
    assert back == front


EMPTY_DEPENDENCIES = _load(
    FIXTURE_DIR / "07-builder-accepts-resolved-dependencies-empty.json"
)


def test_empty_dependencies_fixture_changes_only_the_controls_dependency_list() -> None:
    paired = copy.deepcopy(CONTROL)
    statement = _attestation(paired)
    assert statement is not None
    assert statement["predicate"]["buildDefinition"]["resolvedDependencies"]
    statement["predicate"]["buildDefinition"]["resolvedDependencies"] = []
    # Names, explanation and expected appraisals describe the pair, not its evidence.
    for key in ("name", "description", "expected"):
        paired[key] = EMPTY_DEPENDENCIES[key]
    assert paired == EMPTY_DEPENDENCIES


@pytest.mark.parametrize("depth", DEPTHS)
def test_empty_dependencies_pair_pins_the_complete_appraisal(depth: str) -> None:
    assert verify(CONTROL, depth) == {
        "outcome": "accept",
        "verified_depth": depth,
        "failures": [],
        "unresolved": [],
    }
    assert verify(EMPTY_DEPENDENCIES, depth) == {
        "outcome": "accept",
        "verified_depth": "builder" if depth == "transitive" else depth,
        "failures": [],
        "unresolved": ["resolved_dependencies_absent"] if depth == "transitive" else [],
    }


def test_a_missing_key_only_dependency_check_is_caught_by_the_empty_list_pair() -> None:
    """The old six fixtures pass this shortcut; the new pair observes its false depth."""

    def missing_key_only(vector: dict[str, Any]) -> bool:
        statement = _attestation(vector)
        if statement is None:
            return False
        return "resolvedDependencies" not in statement.get("predicate", {}).get(
            "buildDefinition", {}
        )

    weakened = tuple(
        Rule(rule.code, rule.depth, rule.effect, missing_key_only)
        if rule.code == "resolved_dependencies_absent"
        else rule
        for rule in RULES
    )
    # Establish the audit's gap, including the accepting control, rather than merely
    # declaring that a mutant exists. All 18 original depth comparisons still pass, and
    # so do the 21 that `08` to `14` add.
    for name, vector in FIXTURES:
        if name == "07-builder-accepts-resolved-dependencies-empty":
            continue
        for depth in DEPTHS:
            assert verify(vector, depth, weakened) == vector["expected"][depth]
    for depth in DEPTHS:
        assert verify(CONTROL, depth, weakened) == CONTROL["expected"][depth]
        if depth != "transitive":
            assert verify(EMPTY_DEPENDENCIES, depth, weakened) == EMPTY_DEPENDENCIES[
                "expected"
            ][depth]
    wrong = verify(EMPTY_DEPENDENCIES, "transitive", weakened)
    assert wrong == {
        "outcome": "accept",
        "verified_depth": "transitive",
        "failures": [],
        "unresolved": [],
    }
    assert wrong != EMPTY_DEPENDENCIES["expected"]["transitive"]
