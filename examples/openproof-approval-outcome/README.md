# OpenProof approvals as `approval-outcome` references

A TRACE Trust Record can point at the human approval a run was taken under. These
fixtures show that composition with approvals recorded by
[OpenProof](https://github.com/antagoninc/openproof): the record carries a `references`
entry with `rel: "approval-outcome"`, its `id` is derived from the approval's own
signing bytes, and its `digest` is the SHA-256 of the RFC 8785 canonical form of the
approved request (the signed approval, the exact content and the owner's passkey
assertion).

Full mapping and rationale: [`docs/crosswalks/openproof-approvals.md`](../../docs/crosswalks/openproof-approvals.md).

The OpenProof objects here (the signed trust, the approvals, the receipt and the
checkpoint) were made by version 0.9.0 of the `openproof-witness` binary. All but one
came from a single OpenProof home: an owner passkey, two approvals of the same document
version, the first executed and witnessed, the second refused by the receiver because
the document had moved on. The exception is case `05`'s approval, which the same binary
signed with a key outside the owner's trust. The generator made the rest in Python: the
Trust Records, the passkey assertions (from a software P-256 key standing in for a
platform authenticator), the store layout, and the altered store.

The generator is
[`integrations/trace/generate_examples.py`](https://github.com/antagoninc/openproof/blob/d85c24a1ec9228de7c4876904f260a0093312b70/integrations/trace/generate_examples.py)
in the OpenProof repository, and the JSON files here are byte-identical to its output
committed there. It is not run here, because OpenProof is not a dependency of this
repository.
[`tests/test_openproof_approval_outcome_fixtures.py`](../../tests/test_openproof_approval_outcome_fixtures.py)
re-verifies all of it on every run without importing OpenProof: the TRACE signatures,
each reference digest recomputed with `rfc8785`, the Ed25519 signatures OpenProof made
over its OPEC-1 bytes, and the passkey assertions of cases `01` and `03`. A signature is
not enough for OpenProof, which first reads each object through a typed parse and its
`validate`; the test applies typed parsing and validation checks as described in the
crosswalk. It also rebuilds case `01` under keys it generates at run time and makes
130 single changes, each signed again. For each change it turns off the named
comparison and expects the change to pass. Six of the 78 named comparisons are not
covered by these single-defect cases: four are exercised through receipts that do
not place a request in history, and two have no defect that only they catch. The
crosswalk explains those controls and their limits.

This does not establish agreement with OpenProof for every signed input. The
Python client-data parser currently collapses nested duplicate members before
checking their values for lone surrogates and excessive depth. An earlier value
hidden by a later duplicate can therefore escape those checks. That parser gap
remains a follow-up in [PR #660](https://github.com/agentrust-io/trace-spec/pull/660#pullrequestreview-6376512712).

Those tests run the Python in that file. They do not run OpenProof's Rust or Go
verifier. The separate opt-in comparison below runs the pinned Go verifier for
the two fixtures that provide a complete history; it reports the other three
as not comparable.

## Fixture cases

Expected results are machine-readable in [`expected.json`](expected.json). Every
record verifies as a TRACE record; what differs is what the reference resolves to.

| Record | Store | Reference | Digest | Attributable | Executed | Witnessed | Verdict |
|---|---|---|---|---|---|---|---|
| `01-approval-executed.json` | `openproof-approvals.json` | resolves | matches | yes | yes | yes | approval confirmed and executed |
| `02-approval-altered-after-issue.json` | `openproof-approvals-altered.json` | resolves | **differs** | n/a | n/a | n/a | approval contradicted |
| `03-approved-not-executed.json` | `openproof-approvals.json` | resolves | matches | yes | **no receipt** | n/a | approved, not executed |
| `04-reference-unresolvable.json` | `openproof-approvals.json` | **no such entry** | n/a | n/a | n/a | n/a | approval unconfirmed |
| `05-approval-outside-trust.json` | `openproof-approvals.json` | resolves | matches | **no** | n/a | n/a | approval not attributable |

`Witnessed` means the witness key signed a checkpoint whose count and head are this
receipt's. It does not mean the history before the receipt was replayed or compared with
a checkpoint pinned elsewhere.

`02` is the same approval with its content rewritten in the store after the record was
issued. The record's digest no longer matches, and the content would no longer hash to
the approved `content_sha256` either.

`03` is a second approval of the same document version. The receiver refused it because
the first approval executed first, so the store holds no receipt for it.

`04` is what spec section 3.1.2 rule 3 requires: a verifier must not reject a record
because a reference cannot be resolved. The record verifies, and the approval it
points at is reported as unconfirmed, which is a different answer from "no approval".

`05` is an approval signed by a key the owner's trust does not name, carrying another
approval's passkey assertion. Its digest matches, because the store holds exactly what
the record cited. It fails on the authority check, before its passkey assertion is
read.

## Running the checks

```
python -m pytest tests/test_openproof_approval_outcome_fixtures.py
```

To regenerate, run that script from a checkout of `antagoninc/openproof` with `--out`
pointing at an empty directory, then copy its JSON files here. The script deletes and
recreates its `--out` directory, so do not point it at this one, which also holds this
README. A new run makes new keys and identifiers, so it replaces every JSON file here.


## Pinned upstream comparison (opt-in)

`scripts/compare_openproof_fixtures.py` builds the unmodified Go history verifier
from OpenProof commit `d85c24a1ec9228de7c4876904f260a0093312b70`. It refuses a
different or dirty checkout. Install TRACE's development requirements first,
then, from the TRACE root:

```sh
git clone https://github.com/antagoninc/openproof.git ../openproof-comparison
git -C ../openproof-comparison checkout d85c24a1ec9228de7c4876904f260a0093312b70
PYTHONPATH=src python scripts/compare_openproof_fixtures.py \
  --openproof-checkout ../openproof-comparison > comparison.json
```

A Go compiler is required (`--go /path/to/go` selects it). The build uses upstream's
`go.mod` and `go.sum` with `-mod=readonly`; initial dependency downloads require
network access. Verification itself is offline. This experiment was run with Go
1.23.12 and Python 3.12; this is a reproducibility record, not a recommendation
of a production toolchain. Ordinary pytest runs test the adapter's error and
coverage reporting, without downloading or executing Go.

| Fixture | Python assessment | Go history verifier |
|---|---|---|
| 01 | approval confirmed and executed | accepts the single-receipt history |
| 02 | approval contradicted | rejects the altered-content history |
| 03 | approved, not executed | not comparable: no receipt |
| 04 | approval unconfirmed | not comparable: reference unresolved |
| 05 | approval not attributable | not comparable: no receipt |

All five Python assessments are recomputed and checked against `expected.json`.
Only 01 and 02 are submitted to Go, using the committed request, receipt and
checkpoint unchanged. The replay time is the checkpoint's `observed_at`, not
current time. Case 02's rejection does not prove that Go checks TRACE's reference
digest: Go sees the altered request content and its signed history, not the TRACE
record. Cases 03 to 05 cannot produce the complete-history input required by this
CLI; no receipt is fabricated and no missing-evidence result is counted as a pass.

The JSON report contains each assessment, the source pin, compiler version and
built-binary hash. An unexpected outcome, build failure or subprocess error fails
the experiment; only upstream's explicit `verification_failed` exit is classified
as rejection. Upstream uses that generic failure marker, so it does not identify
the precise failing check.

This is implementation diversity, not independent authorship or certification.
The Go verifier does not authenticate the supplied trust under the root, and the
checkpoint supplied as its pin comes from the same fixture store. Therefore this
run adds no independent root authentication, external checkpoint anchoring,
current freshness, persistent rollback protection or physical-effects claim.
It does not compare the 130 single-defect mutations, passkey enrollment boundaries,
non-ASCII canonicalization or multireceipt histories.
