"""Writing behavior-trace blocks at an edge (docs/rfcs/behavior-trace.md).

An edge is a point the agent must pass through: the wrapper, the model gateway,
cMCP. Each keeps its own chain of signed blocks. ``EdgeChain`` holds that chain's
position, signs each block with the edge's key and checks it against the schema
before handing it on, so an edge never emits a block the verifier would reject.

Content (arguments, results, model requests and responses) never enters a block.
It is committed with ``Committer``, an HMAC under a key drawn for the run: equal
content gives equal commitments within the run, which the deviation signals
need, while content cannot be guessed back without the key. Whoever holds the
key and the content can show what a commitment stands for.

Errors are ValueError.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace.behavior import EDGES, PROFILE, _jcs, _validator, block_digest, sign_block

Sink = Callable[[dict[str, Any]], None]

#: Bytes in a run's commitment key.
COMMITMENT_KEY_BYTES = 32

_IDENTIFIER = re.compile(r"[A-Za-z0-9._:/@+-]{1,256}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_RUN_FILE_MEMBERS = frozenset({"run_id", "edge_key", "commitment_key", "blocks"})


def identifier(value: str) -> tuple[str, bool]:
    """*value* itself when it is a block identifier, else ``sha256:`` of its UTF-8
    bytes; the flag says it was hashed, which the block marks as derived.

    Unkeyed on purpose: names of tools, servers and models are not secret, and
    the same name then has the same identifier in every run. A name that looks
    like a digest is hashed too, so it is never mistaken for a hashed one.
    """
    if not isinstance(value, str):
        raise ValueError("value must be a str")
    if _IDENTIFIER.fullmatch(value) and not _DIGEST.fullmatch(value):
        return value, False
    raw = value.encode("utf-8", "surrogatepass")
    return "sha256:" + hashlib.sha256(raw).hexdigest(), True


@dataclass(frozen=True)
class RunContext:
    """What the wrapper hands one edge for one run: the run, the edge's signing
    key, the run's commitment key, and where the edge writes its blocks."""

    run_id: str
    edge_key: Ed25519PrivateKey
    commitment_key: bytes
    blocks: pathlib.Path


def load_run_file(path: str | os.PathLike[str]) -> RunContext:
    """Read a run file the wrapper wrote for one edge, strictly::

        {"run_id": "sha256:<64 hex>",
         "edge_key": "<unpadded base64url Ed25519 private key, 32 bytes>",
         "commitment_key": "<unpadded base64url, at least 32 bytes>",
         "blocks": "<path the edge appends its blocks to>"}
    """
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError("path must be a str or os.PathLike")
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read run file {path!r}: {exc}") from exc
    try:
        raw = json.loads(text, object_pairs_hook=_unique, parse_constant=_finite)
    except RecursionError as exc:
        raise ValueError("run file is nested too deeply") from exc
    if not isinstance(raw, dict) or set(raw) != _RUN_FILE_MEMBERS:
        raise ValueError("run file must hold exactly run_id, edge_key, commitment_key and blocks")
    if not isinstance(raw["run_id"], str) or not _DIGEST.fullmatch(raw["run_id"]):
        raise ValueError("run_id must be sha256:<64 hex>")
    seed = _b64url(raw["edge_key"], "edge_key")
    if len(seed) != 32:
        raise ValueError("edge_key must be a 32-byte Ed25519 private key")
    commitment_key = _b64url(raw["commitment_key"], "commitment_key")
    if len(commitment_key) < COMMITMENT_KEY_BYTES:
        raise ValueError(f"commitment_key must be at least {COMMITMENT_KEY_BYTES} bytes")
    if not isinstance(raw["blocks"], str) or not raw["blocks"]:
        raise ValueError("blocks must be a path")
    return RunContext(
        run_id=raw["run_id"],
        edge_key=Ed25519PrivateKey.from_private_bytes(seed),
        commitment_key=commitment_key,
        blocks=pathlib.Path(raw["blocks"]),
    )


def _b64url(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value) or len(value) % 4 == 1:
        raise ValueError(f"{name} must be unpadded base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:
        raise ValueError(f"{name} must be canonical base64url")
    return raw


def new_commitment_key() -> bytes:
    """A fresh key for one run's commitments."""
    return secrets.token_bytes(COMMITMENT_KEY_BYTES)


class Committer:
    """Commits content under one run's key."""

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) < COMMITMENT_KEY_BYTES:
            raise ValueError(f"commitment key must be at least {COMMITMENT_KEY_BYTES} bytes")
        self._key = key

    def bytes(self, data: bytes) -> str:
        """Commit to *data* exactly as given, such as a request body on the wire."""
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("data must be bytes")
        return "hmac-sha256:" + hmac.new(self._key, bytes(data), hashlib.sha256).hexdigest()

    def json(self, value: Any) -> str:
        """Commit to a JSON value in its RFC 8785 form, so equal values (key order and
        number spelling aside) give equal commitments."""
        return self.bytes(_jcs(value))


class EdgeChain:
    """One edge's chain within one run.

    ``append`` signs a block, checks it, hands it to *sink* and only then
    advances the chain, so a refused block leaves the chain as it was. Safe to
    call from several threads.
    """

    def __init__(
        self,
        edge: str,
        key: Ed25519PrivateKey,
        *,
        run_id: str | None,
        sink: Sink | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        if edge not in EDGES:
            raise ValueError(f"edge must be one of {EDGES}")
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("key must be an Ed25519 private key")
        if run_id is None and edge != "wrapper":
            raise ValueError("only the wrapper starts a run; other edges need its run_id")
        if sink is not None and not callable(sink):
            raise ValueError("sink must be callable or None")
        if clock is not None and not callable(clock):
            raise ValueError("clock must be callable or None")
        self.edge = edge
        self.run_id = run_id
        self._key = key
        self._sink = sink
        self._clock = clock if clock is not None else (lambda: int(time.time() * 1000))
        self._lock = threading.Lock()
        self._seq = 0
        self._tip: str | None = None
        self._ended = False

    @property
    def tip(self) -> str | None:
        """Digest of this edge's last block, or None before its first."""
        return self._tip

    @property
    def ended(self) -> bool:
        return self._ended

    def append(
        self,
        kind: str,
        body: Mapping[str, Any],
        *,
        parents: Iterable[str] = (),
        provenance: Mapping[str, str] | None = None,
        duration_ms: int | None = None,
    ) -> dict[str, Any]:
        """Sign, check and emit one block. Returns it."""
        with self._lock:
            if self._ended:
                raise ValueError("the run has ended; nothing follows run_end")
            if kind == "run_start" and (self.edge != "wrapper" or self._seq != 0):
                raise ValueError("run_start is the wrapper's first block")
            first = self._seq == 0
            block: dict[str, Any] = {"v": PROFILE}
            if self.run_id is not None:
                block["run_id"] = self.run_id
            t: dict[str, Any] = {"observed_at": self._clock()}
            if duration_ms is not None:
                t["duration_ms"] = duration_ms
            block.update(
                edge=self.edge,
                seq=self._seq,
                prev=(None if self.edge == "wrapper" else self.run_id) if first else self._tip,
                parents=list(parents),
                kind=kind,
                t=t,
                body=dict(body),
            )
            if provenance:
                block["provenance"] = dict(provenance)
            signed = sign_block(block, self._key)
            errors = sorted(_validator().iter_errors(signed), key=lambda e: list(e.path))
            if errors:
                where = "/".join(str(p) for p in errors[0].path) or "block"
                raise ValueError(f"{kind} block refused at {where}: {errors[0].message}")
            digest = block_digest(signed)
            if self._sink is not None:
                self._sink(signed)
            self._seq += 1
            self._tip = digest
            if kind == "run_start":
                self.run_id = digest
            if kind == "run_end":
                self._ended = True
            return signed

    def heartbeat(self, peers: Mapping[str, str]) -> dict[str, Any]:
        """Record the tips this edge has seen from its peers."""
        return self.append("heartbeat", {"peers": dict(peers)})


def start_run(
    key: Ed25519PrivateKey,
    *,
    contract: str | None = None,
    manifest: str | None = None,
    sink: Sink | None = None,
    clock: Callable[[], int] | None = None,
) -> EdgeChain:
    """Open a run: the wrapper's chain, holding the run_start block.

    *contract* and *manifest* are the digests the run is bound to. The run's id,
    which every other edge needs, is ``chain.run_id`` afterwards.
    """
    chain = EdgeChain("wrapper", key, run_id=None, sink=sink, clock=clock)
    # Only None means "not bound": any other value is checked by the schema, so a
    # run can never start silently unbound to a contract it was given.
    bound = (("contract", contract), ("manifest", manifest))
    body = {name: value for name, value in bound if value is not None}
    chain.append("run_start", body)
    return chain


class JsonlSink:
    """Appends each block as one JSON line and flushes it to disk before returning,
    so a block reported as emitted survives a crash of the edge."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        if not isinstance(path, (str, os.PathLike)):
            raise ValueError("path must be a str or os.PathLike")
        self.path = pathlib.Path(path)
        # Fail now, not at the first block: an edge that cannot write must not start.
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.open("a", encoding="utf-8").close()
        except OSError as exc:
            raise ValueError(f"cannot write blocks to {str(self.path)!r}: {exc}") from exc
        self._lock = threading.Lock()

    def __call__(self, block: dict[str, Any]) -> None:
        line = json.dumps(block, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON member {key!r}")
        out[key] = value
    return out


def _finite(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token}")


def read_jsonl(path: str | os.PathLike[str]) -> list[Any]:
    """The values in a JsonlSink file, in order, parsed strictly: a repeated member
    or NaN/Infinity is refused, since two parsers could read it two ways."""
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError("path must be a str or os.PathLike")
    try:
        with pathlib.Path(path).open(encoding="utf-8") as handle:
            return [
                json.loads(line, object_pairs_hook=_unique, parse_constant=_finite)
                for line in handle
                if line.strip()
            ]
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read {path!r}: {exc}") from exc
