# TRACE v0.2 claim examples

Each top-level JSON file in this directory is a TRACE v0.2 claim-shape example that
validates as-is against `schema/trace-claim.json` (no preprocessing, no comment
stripping). These five files are unsigned and do not pass conformance at any level.

To see the Level 0 failure on an archived example, run:

```bash
python -m pip install ./conformance
trace-tests verify --record examples/amd-sev-snp.json --level 0 --max-age 2147483647
```

The command exits 1: `TR-SIG-005` reports the missing signature as `UNVERIFIED`,
and the Level 0 verdict is `FAIL`. These examples show the claim fields, not
cryptographically verifiable Trust Records. Use `agentrust_trace.sign_record()`
with a signing key to produce a signed record; see
[docs/quickstart.md](../docs/quickstart.md). The verifier also checks every other
requirement for the requested level. `TR-ENV-002` enforces a 24-hour maximum
record age by default, so an archived example needs an explicit `--max-age` to
isolate its signature result.

- `intel-tdx.json`: Intel TDX example.
- `amd-sev-snp.json`: AMD SEV-SNP example.
- `nvidia-h100.json`: NVIDIA H100 Confidential Computing example.
- `tpm2.json`: TPM 2.0 example.
- `sandbox-runtime.json`: a sandboxed agent runtime in the shape a `tpm2` attestation
  produces. Its measurement, nonce and key are placeholders; see
  `docs/integration/sandbox-runtime.md`. Produced by `TraceSandboxAdapter`; the decision
  log is a kernel-sandbox policy trace rather than MCP tool calls.
- `action-receipts/`: informative fixture shapes for action-level receipt
  verification. These are not TRACE Trust Records and are not validated against
  `schema/trace-claim.json`.
- `build-provenance-depth/`: fourteen vectors that separate the three depths a verifier can
  stop at when checking `build_provenance`, including an accepting control. Separating
  vectors introduce a rejection or a named depth downgrade, so the stopping point is
  visible in the complete appraisal. The explicit-empty-list fixture pairs with the
  control to catch a missing-key-only check. `08` to `13` vary where a defective
  dependency sits in a list of three and how many there are, so a verifier that skips one
  of the three positions or inputs, or stops at its first finding, is told apart. `14`
  repeats `05` under a context that trusts its issuer. Informative: not Trust Records, not
  validated against `schema/trace-claim.json`. See that directory's README.
- `reproducibility-claim/`: 21 signed Trust Records that pin the shape rules spec
  section 3.1.4 states for the `reproducibility` claim and its `appraisal.re_execution`
  result: two vectors per rule and five accepting records. Each file is a test-vector
  envelope; the record is under `record`, and the digests the claim carries recompute
  from the JSON under `context`. See that directory's README.
- `platform-measurement-appraisal/`: 44 signed Trust Records that pin the shape rules
  spec section 3.1.5 states for `appraisal.platform_measurement`, two vectors per rule,
  and what a relying party reads off an accepting record, layer by layer: five
  case-and-twin pairs, an accepting twin for every rejection, and two records carrying
  published measurements. Each file is a
  test-vector envelope; the record is under `record`. See that directory's README.
- `canonicalization-boundary/`: three signed Trust Records that separate an
  RFC 8785-conformant canonicalizer from `json.dumps(sort_keys=True)`, which
  §3.2.2 requires and names as insufficient. Each file is a test-vector envelope;
  the Trust Record is under the `record` key and validates against the schema.
  See that directory's README.
- `number-spelling/`: seven signed Trust Records for a rule proposed on #247 and not yet
  accepted: an integer-typed member is decided by its value, not by how it is written.
  `iat` written `1785000000`, `1785000000.0` and `1.785e9` carries one signature and
  verifies; a fractional value and a value past the safe-integer range are each rejected
  in two spellings. Each file is a test-vector envelope with the record under `record`.
  See that directory's README, which also counts the published records the rule changes.
- [`wcm-renewal-decision/`](wcm-renewal-decision/README.md) shows how an
  `authorized-intent` reference points to a historical WCM renewal decision.
  The example includes a `references` fragment and an offline check of the
  decision's digests and signature.
- `condition-appraisal/`: five signed Trust Records, each citing an independent check's
  finding through a `references` entry with `rel: "condition-appraisal"`, against an
  appraisal store committed beside them: verified, altered after issue, a fail that
  verifies exactly as the pass does, unresolvable, and an issuer whose key the relying
  party does not hold. Every digest recomputes; see that directory's README and
  `docs/references-registry.md`.
- `observed-effect/`: five signed Trust Records, each citing an observed mutation
  interval through a `references` entry with `rel: "observed-effect"`, against an effect
  store committed beside them: verified, altered after issue, an interval where the
  observer and the observed party disagree that verifies exactly as the agreeing one
  does, unresolvable, and an observer whose key the relying party does not hold. Every
  digest recomputes; see that directory's README and `docs/references-registry.md`.
- `applicability-assessment/`: six signed Trust Records, each citing an assessor's
  statement of whether a stated legal provision applies to a stated party through a
  `references` entry with `rel: "applicability-assessment"`, against an assessment store
  committed beside them: an `applies` assessment verified, altered after issue, a
  `does-not-apply` and an `undetermined` assessment that verify identically to `applies`,
  unresolvable, and an issuer whose key the relying party does not hold. Every digest
  recomputes; see that directory's README and `docs/references-registry.md`.
- `position-commitment/`: seven signed v0.3 draft Trust Records, each carrying a
  `position-commitment` entry with `validation: "recompute"` and no resolver, beside the
  proofs a holder presents and a separate `relying-party.json` holding the committer keys,
  the identity it holds each one for, and the sequence the relying party supplies itself: a
  position established, the same proof on another record, no proof held, a proof altered to
  an earlier position, a proof whose only committer key is the one it carries, the same
  commitment taken under SHA-384, and a validly signed proof naming a different committer
  than the one the relying party holds its key for. Every digest recomputes; see that
  directory's README and `docs/references-registry.md`.
- `signature-encoding/`: three signed Trust Records that separate a canonically-encoded
  embedded signature from two non-canonical respellings of the same 64 bytes. Proposed,
  not accepted normative text (#247); carries a `scan_published_signatures.py` tool
  that reports how many published signatures are already canonical. See that
  directory's README.
- [`mcp-retry/`](mcp-retry/README.md): executable example writing a signed v0.2 record
  binding two synthetic MCP attempts and full paginated declaration snapshots. A lost response stays
  unknown after retry success; an uncalled tool changes between captures.
  Informative local format, not an implementation of the proposed v0.3 profile.
- [`signature-execution-boundary/`](signature-execution-boundary/README.md): executable example
  demonstrating the boundary between a valid Ed25519 signature and verified execution:
  verifying against a separately retained trusted key, rejecting a modified signed field,
  rejecting a wrong issuer key (and `cnf.jwk` substitution), and showing that a trusted
  issuer can sign invented execution claims that pass `verify_record()` until external
  evidence is appraised.

The schema sets `additionalProperties: false`, so examples must not carry
non-schema keys such as `_comment`. Keep descriptive notes in this file.
