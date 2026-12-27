# A WCM renewal decision as an `authorized-intent` reference

Suppose an operator needs a renewal decision before allowing a later
operation in an active custody session. The operator can cite that decision
in the operation's Trust Record. [`references.json`](references.json) shows
just the [TRACE v0.2 §3.1.2](../../spec/trace-v0.2.md#312-references-facts-this-record-points-at)
fragment for this scenario.

The [historical decision](renewal-decision.json) has `renewed` set to `true`.
In this WCM example the 60 seconds between `issued_at` and `expires_at` were
the window for applying the decision to the active session. The decision
gives no custody lease duration. It does not tell us whether the renewal
was applied or when, if ever, a workload ran. The ordering above is an
assumption of the example.

## Resolve the reference

In this example, `wcm-demo-archive-operator` is the local operator responsible
for retaining the decision and supplying it by `id`. The operator matches
`id` in [`reference-bindings.json`](reference-bindings.json) and returns the
file named by `offline_target`. The role carries no authority to judge the
decision. It implies no hosted service or retention commitment by Custodian.

The binding file describes three SHA-256 inputs specific to this example.

| Field | Bytes hashed |
|---|---|
| `id` | WCM signing payload, excluding `signature_b64url` |
| `digest` | WCM canonical decision, including `signature_b64url` |
| `exact_file_sha256` | The file as stored, including whitespace and nulls |

The first two encodings omit null object members recursively. Only `id` and
`digest` go into the reference alongside `rel` and `resolver`.

## Check the local copy

Run this from the example directory with Python 3.11+ and `cryptography` installed.
The encoding below is specific to this fixture. TRACE records use §3.2.2.

```sh
python3 - <<'PY'
import json
from base64 import urlsafe_b64decode
from hashlib import sha256
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def omit_nulls(obj):
    return {k: v for k, v in obj.items() if v is not None}

def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def digest(data):
    return "sha256:" + sha256(data).hexdigest()

ref, = json.loads(Path("references.json").read_bytes())["references"]
binding = json.loads(Path("reference-bindings.json").read_bytes())
pins = json.loads(Path("trust-pins.json").read_bytes())
if (ref["resolver"] != "wcm-demo-archive-operator"
        or not ref["rel"] == binding["rel"] == "authorized-intent"
        or ref["id"] != binding["id"]
        or binding["offline_target"] != "renewal-decision.json"):
    raise SystemExit("Reference unresolved")
raw = Path(binding["offline_target"]).read_bytes()
if digest(raw) != binding["exact_file_sha256"]:
    raise SystemExit("File bytes differ")
decision = json.loads(raw, object_hook=omit_nulls)
if not digest(encode(decision)) == ref["digest"] == binding["digest"]:
    raise SystemExit("Decision digest mismatch")
signature = urlsafe_b64decode(decision.pop("signature_b64url") + "==")
payload = encode(decision)
if digest(payload) != ref["id"]:
    raise SystemExit("Signing payload ID mismatch")
key = urlsafe_b64decode(pins["broker_public_key_b64url"] + "=")
Ed25519PublicKey.from_public_bytes(key).verify(signature, payload)
print("File, digest and ID match. Signature verifies under the demo key.")
PY
```

The check uses only the broker public key from [the supplied pins](trust-pins.json).
It does not establish who controls that key or verify any hardware claim.
The local check stops if a required file is missing, a reference or hash
check fails, or the signature does not verify.

A Trust Record signature covers the pointer. Resolving the pointer adds no
attested evidence. Failure to resolve it alone cannot invalidate the record.

## Source

Credit to Mohammed Zoheb Shaik (@zohebk8s) and Custodian. Shaik confirmed
the renewal window above and licensed the three original files under
Apache-2.0. The decision, bindings and trust pins are included unchanged.
