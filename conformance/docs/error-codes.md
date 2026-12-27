# Error Codes

Look up a code from a failed or unverified check here: what it means and how to fix the record. Every finding the suite reports carries a code of the form `TR-<MODULE>-<NNN>`, where the middle part names the [module](modules.md) (the group of checks) and the number names the check.

## TR-ENV: Envelope

| Code | Description | How to fix |
|------|-------------|------------|
| TR-ENV-001 | Missing or invalid `eat_profile` URI | Set `eat_profile` to `"tag:agentrust-io.com,2026:trace-v0.2"` |
| TR-ENV-002 | `iat` is missing, not an integer, or out of range | Set `iat` to a Unix timestamp integer (e.g. `int(time.time())`) |
| TR-ENV-003 | `subject` does not match SPIFFE URI or DID pattern | Use `spiffe://<trust-domain>/<path>` or a `did:` URI |
| TR-ENV-004 | `cnf` is absent or not an object, `cnf.jwk` is absent or not an object, or `cnf.jwk.kty` is absent | Populate `cnf.jwk` with at least `kty`. This checks that one field; TR-ENV-006 checks the rest of the required set |
| TR-ENV-005 | `cnf.jwk` carries private key material (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`) | Publish the public half only. RFC 8747 makes `cnf` a confirmation key, and a record is signed and usually anchored, so a key exposed this way must be treated as compromised and the identity revoked |
| TR-ENV-006 | A member of the schema's required tree is absent, `null` or of another JSON type (the message names each, such as `model.provider is missing`, `appraisal is null` or `runtime is not an object`) | Add it with its type. A record that cannot fill a field truthfully is not a complete TRACE record and does not pass Level 0 |
| TR-ENV-007 | The complete TRACE claim violates the packaged JSON Schema, the schema resource is unavailable or invalid, or the record is too deeply nested to validate | Fix the reported schema constraint in the record. If the schema cannot be loaded or resolved, repair the conformance installation; verification fails closed. This gate runs before the hand-written checks at every level |

## TR-SIG: Signature

| Code | Description | How to fix |
|------|-------------|------------|
| TR-SIG-001 | In a `cmcp-runtime` envelope: `signature` is missing or empty, or the Ed25519 verification outcome for the claim | Sign the claim with an Ed25519 key and leave the signed fields unchanged. A plain TRACE record reports its signature outcome under TR-SIG-005, not here |
| TR-SIG-002 | In a `cmcp-runtime` envelope: `cnf.jwk` is not an OKP/Ed25519 key, or `cnf.jwk.x` is missing | Populate `cnf.jwk` with the OKP public key `{"kty":"OKP","crv":"Ed25519","x":"..."}`; `sign_record()` does this automatically. A plain TRACE record reports key type under TR-SIG-004 |
| TR-SIG-004 | `cnf.jwk` carries private key material (a `d` member), or `cnf.jwk.kty` is missing or names an unsupported key type (`OKP` and `EC` are accepted) | Remove `d` and embed only the public form of the JWK; `key_to_jwk()` returns it. For key type, use `OKP` or `EC`; Ed25519 signature verification additionally requires `kty: "OKP"` with `crv: "Ed25519"`, and a supported key that is not that pair passes this check and fails TR-SIG-005 |
| TR-SIG-005 | The signature check outcome: the Ed25519 verification result, a signature that cannot be verified, a signature left unchecked because `cnf.jwk` carried private key material, or no signature at all. With no signature it is FAIL at Level 1 and above and `UNVERIFIED` at Level 0; that unverified finding also fails the Level 0 run | Sign the record with `sign_record(record, key)` and do not change the signed fields afterwards. An unsigned record is reported as unverified rather than skipped and cannot receive a conformance PASS at any level |

## TR-RTE: Runtime

| Code | Description | How to fix |
|------|-------------|------------|
| TR-RTE-001 | `runtime` is missing or not an object, or `runtime.platform` is not in the registered set, or is `software-only` at Level 1 and above | Use a value from the `runtime.platform` enum in `schemas/trace-claim.json`. `software-only` carries no hardware attestation evidence and is accepted only at Level 0 |
| TR-RTE-002 | `runtime.measurement` is not a valid `sha256:` or `sha384:` digest | Provide `sha256:` + 64 hex chars or `sha384:` + 96 hex chars; format only, all-zero values also match this check |
| TR-RTE-003 | `runtime.rim_uri` is present and is not an `https://` URI | Remove `runtime.rim_uri` if not using a RIM, or set it to an `https://` URI. The URI is not resolved and the manifest behind it is not checked; this is a format check |
| TR-RTE-004 | Level 1+ verification is missing the verifier challenge nonce or the nonce does not match | Supply the verifier's expected nonce and require the attested runtime nonce to match it |

## TR-POL: Policy

| Code | Description | How to fix |
|------|-------------|------------|
| TR-POL-001 | `policy.bundle_hash` is not a valid `sha256:` or `sha384:` digest | Compute `sha256:` + 64 hex chars, or `sha384:` + 96 hex chars, over your policy bundle bytes. Both are accepted by the schema and by the module |
| TR-POL-002 | `policy.enforcement_mode` is not `enforce`, `advisory`, `silent`, or `declared` | Replace `"strict"` or `"monitor"` with one of the four accepted values; `"declared"` is the honest value for a producer that binds a policy without evaluating it |
| TR-POL-003 | `policy.policy_uri` is malformed, the resolved bytes disagree with `policy.bundle_hash`, or the expected-policy comparison finds a mismatch. A same-algorithm expectation can establish a mismatch without resolving the bundle, including when `policy_uri` is absent. An expectation in another algorithm that cannot be compared, because `policy_uri` is absent or null, no resolver was supplied, or the bundle could not be read, is unverified and fails every level. Otherwise an unreadable bundle is unverified, and absent `policy_uri` or an absent resolver skips resolution | Supply the expected policy hash as verifier context. Point `policy_uri` at bytes matching `bundle_hash`. Expectations using another algorithm require resolved bytes for comparison |

## TR-APR: Appraisal

| Code | Description | How to fix |
|------|-------------|------------|
| TR-APR-001 | `appraisal` is absent or not an object, or `appraisal.status` is absent or not one of `affirming`, `warning`, `contraindicated`, `none` | Set `appraisal.status` to one of the four values the schema enumerates. An absent or non-object `appraisal` is reported as this code alone, not as a cascade |
| TR-APR-002 | `appraisal.verifier` is absent, not a string, or not an absolute URI | Set `appraisal.verifier` to the absolute URI identifying the verifier that produced the appraisal. A relative reference is rejected: the schema asks for `format: "uri"`, and a reader cannot dereference a name with no scheme |
| TR-APR-003 | `appraisal.policy_ref` is present and is not an absolute URI. Skipped when the field is absent, which is permitted | Point `policy_ref` at the appraisal policy with an absolute URI, or omit it. Only the shape of the name is checked; TR-APR never resolves it |
| TR-APR-004 | `appraisal.timestamp` is present and is not an integer of epoch seconds, or is in the future. Skipped when the field is absent, which is permitted | Set `appraisal.timestamp` to the epoch second the appraisal was produced. An appraisal dated in the future asserts something that has not happened, on the same ground TR-ENV-002 applies to `iat` |
| TR-APR-005 | `appraisal.status` is not `affirming` at Level 1 or above. Skipped at Level 0, where `docs/levels.md`'s illustrative field shape carries `none` | Re-run the appraisal until it affirms, or check the record at Level 0 |
| TR-APR-006 | A present `appraisal.platform_measurement` does not name the same measurement as `runtime.measurement`, or either value cannot be compared as a string. Skipped when the optional appraisal result is absent | Appraise the runtime measurement in this record and set `appraisal.platform_measurement.measurement` to that exact value; do not reuse a result from another run |

## TR-TXN: Transcript

| Code | Description | How to fix |
|------|-------------|------------|
| TR-TXN-001 | `tool_transcript.hash` is not a valid `sha256:` or `sha384:` digest | Set `tool_transcript.hash` to `sha256:` + 64 hex chars or `sha384:` + 96 hex chars of the Merkle root of the tool call log |
| TR-TXN-002 | `tool_transcript.call_count` is negative or not an integer | Set `tool_transcript.call_count` to a non-negative integer (0 is valid for sessions with no tool calls) |

## TR-ANC: Transparency

| Code | Description | How to fix |
|------|-------------|------------|
| TR-ANC-001 | `transparency` is absent or empty, is not a string, or is not an `https://` URI with a host | Submit the record to a SCITT transparency log and set `transparency` to the returned receipt URI. The URI is not resolved and the receipt behind it is not fetched; this is a format check on the pointer, and TR-ANC-002 is what checks the anchor |
| TR-ANC-002 | No anchor receipt or no registry entry was supplied, either is malformed, the receipt's `merkle_root` or `leaf_count` differs from the entry's, or replaying the inclusion proof does not reproduce the committed `merkle_root` | Pass the receipt with `--receipt` and the registry entry it commits to with `--entry`. Without both, Level 2 cannot pass. A receipt whose root or count differs from the entry's does not describe that entry. If the proof does not verify, the record is not in that tree or it has been modified since it was anchored. A pass does not check that the entry is the one the `transparency` URI names |

## TR-SCA: Provenance

| Code | Description | How to fix |
|------|-------------|------------|
| TR-SCA-001 | `build_provenance.slsa_level` is not 0 to 3 | Set `build_provenance.slsa_level` to an integer 0 to 3 matching your SLSA build level |
| TR-SCA-002 | `build_provenance.digest` is not a valid `sha256:` or `sha384:` digest | Set `build_provenance.digest` to `sha256:` + 64 hex chars or `sha384:` + 96 hex chars of the container image or artifact digest |
