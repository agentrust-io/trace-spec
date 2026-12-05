# Vector names and Level 0 verdicts

The JSON files imported from `trace-tests` keep their original published names
and bytes, as recorded in `conformance/import-manifest.json`. In those historical
names, `valid_` describes the field or schema fixture used by a test. It does
not promise that the entire record passes current conformance checks.

With the age bound lifted for these archived fixtures, the Level 0 CLI results
on this branch are:

| Vector | Level 0 result | Reason |
|--------|----------------|--------|
| `valid_level0.json` | FAIL | unsigned; TR-SIG-005 is UNVERIFIED and counts as a failure |
| `valid_level0_with_transcript.json` | FAIL | unsigned; TR-SIG-005 is UNVERIFIED and counts as a failure |
| `valid_appraisal_full.json` | FAIL | unsigned; TR-SIG-005 is UNVERIFIED and counts as a failure |
| `valid_openshell_import.json` | FAIL | unsigned, and its relative `appraisal.verifier` fails TR-APR-002 |
| `signed_root.json` | PASS | signed positive control at Level 0 |

For example, run from the repository root:

```bash
python -m pip install ./conformance
trace-tests verify --record conformance/tests/vectors/valid_level0.json \
  --level 0 --max-age 2147483647
```

The large age bound applies only to replaying an archived fixture; it does not
change the verifier's default freshness check.
