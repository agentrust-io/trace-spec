"""Writing behavior-trace blocks at an edge (docs/rfcs/behavior-trace.md).

An edge is a point the agent must pass through: the wrapper, the model gateway,
cMCP. Each keeps its own chain of signed blocks. ``EdgeChain`` holds that chain's
position, signs each block with the edge's key and checks it against the schema
before handing it on, so an edge never emits a block the verifier would reject.

Content (arguments, results, model requests and responses) never enters a block.
It is committed with ``Committer``, an HMAC under a key drawn for the run: equal
content gives equal commitments within the run, which the deviation signals
need, while content cannot be guessed back without the key. Whoever holds the
key and the content can show what a commitment stands for. When the run file
names a content file, the edge also keeps what it commits to there
(``ContentLog``), for the run's owner; it never enters a block.

An edge may state facts about itself (``ext``, such as its ``attestation``) in
its heartbeats, and the wrapper in ``run_start``: signed, labelled ``asserted``.

Errors are ValueError.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import pathlib
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_trace.behavior import EDGES, PROFILE, _jcs, _validator, block_digest, sign_block

Sink = Callable[[dict[str, Any]], None]

logger = logging.getLogger(__name__)

#: Bytes in a run's commitment key.
COMMITMENT_KEY_BYTES = 32

_IDENTIFIER = re.compile(r"[A-Za-z0-9._:/@+-]{1,256}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# The schema's ext: names, and at most this many. A string value is an
# identifier or a commitment, and every commitment is an identifier too.
_EXT_NAME = re.compile(r"[A-Za-z0-9._:/@+~-]{1,64}")
_EXT_MAX = 32
# Not following a link planted at a path the edge writes; Windows has no such flag.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
# A FIFO in place of the content file must not block the edge. Linux never
# blocks a read-write open of a FIFO (and fstat then refuses it); POSIX leaves
# that open undefined, so O_NONBLOCK keeps it from blocking elsewhere.
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_RUN_FILE_MEMBERS = frozenset({"run_id", "edge_key", "commitment_key", "blocks"})
_RUN_FILE_OPTIONAL = frozenset({"heartbeat", "tips", "content"})
_MAX_SAFE = 2**53 - 1
#: Heartbeat defaults of the trust design; a task contract's ``heartbeat`` overrides them.
HEARTBEAT_EVERY_SECONDS = 10
HEARTBEAT_EVERY_BLOCKS = 10


class SinkDeliveryUncertainError(ValueError):
    """The sink did not confirm delivery; this chain cannot be used again."""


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
    every_seconds: int = HEARTBEAT_EVERY_SECONDS
    every_blocks: int = HEARTBEAT_EVERY_BLOCKS
    #: Where the run's edges share their tips, or None for none.
    tips: pathlib.Path | None = None
    #: Where this edge keeps what it commits to, or None to keep nothing.
    content: pathlib.Path | None = None


def load_run_file(path: str | os.PathLike[str]) -> RunContext:
    """Read a run file the wrapper wrote for one edge, strictly::

        {"run_id": "sha256:<64 hex>",
         "edge_key": "<unpadded base64url Ed25519 private key, 32 bytes>",
         "commitment_key": "<unpadded base64url, at least 32 bytes>",
         "blocks": "<path the edge appends its blocks to>",
         "heartbeat": {"every_seconds": 10, "every_blocks": 10},   (optional)
         "tips": "<directory the run's edges share tips in>",      (optional)
         "content": "<file this edge keeps committed content in>"} (optional)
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
    if (
        not isinstance(raw, dict)
        or not _RUN_FILE_MEMBERS <= set(raw)
        or not set(raw) <= _RUN_FILE_MEMBERS | _RUN_FILE_OPTIONAL
    ):
        raise ValueError(
            "run file must hold run_id, edge_key, commitment_key and blocks,"
            " and optionally heartbeat, tips and content"
        )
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
    beat = raw.get("heartbeat", {})
    if not isinstance(beat, dict) or not set(beat) <= {"every_seconds", "every_blocks"}:
        raise ValueError("heartbeat must hold only every_seconds and every_blocks")
    for member in ("every_seconds", "every_blocks"):
        value = beat.get(member, 1)
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= _MAX_SAFE:
            raise ValueError(f"heartbeat.{member} must be a whole number from 1 to 2^53 - 1")
    tips = raw.get("tips")
    if tips is not None and (not isinstance(tips, str) or not tips):
        raise ValueError("tips must be a path")
    content = raw.get("content")
    if content is not None and (not isinstance(content, str) or not content):
        raise ValueError("content must be a path")
    return RunContext(
        run_id=raw["run_id"],
        edge_key=Ed25519PrivateKey.from_private_bytes(seed),
        commitment_key=commitment_key,
        blocks=pathlib.Path(raw["blocks"]),
        every_seconds=beat.get("every_seconds", HEARTBEAT_EVERY_SECONDS),
        every_blocks=beat.get("every_blocks", HEARTBEAT_EVERY_BLOCKS),
        tips=pathlib.Path(tips) if tips is not None else None,
        content=pathlib.Path(content) if content is not None else None,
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
    """Commits content under one run's key. With *keep*, each committed value is
    also handed to it with its commitment (see ContentLog)."""

    def __init__(self, key: bytes, keep: Callable[[str, bytes], None] | None = None) -> None:
        if not isinstance(key, bytes) or len(key) < COMMITMENT_KEY_BYTES:
            raise ValueError(f"commitment key must be at least {COMMITMENT_KEY_BYTES} bytes")
        self._key = key
        self._keep = keep

    def bytes(self, data: bytes) -> str:
        """Commit to *data* exactly as given, such as a request body on the wire."""
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("data must be bytes")
        commitment = "hmac-sha256:" + hmac.new(self._key, bytes(data), hashlib.sha256).hexdigest()
        if self._keep is not None:
            self._keep(commitment, bytes(data))
        return commitment

    def json(self, value: Any) -> str:
        """Commit to a JSON value in its RFC 8785 form, so equal values (key order and
        number spelling aside) give equal commitments."""
        return self.bytes(_jcs(value))


class ContentLog:
    """Keeps what an edge committed to, so the run's owner can see it later: one
    JSON line per distinct commitment, ``{"commitment": ..., "data": <unpadded
    base64url>}``, in a file created 0600. Anyone holding the run's commitment
    key can check each line against the signed block that holds its commitment;
    a line that does not match proves nothing and is not shown. A reader skips
    blank lines and lines that are not JSON.

    Each line is written whole in one append, on a line of its own: after a
    write that stopped part way, the next starts a new line, so the fragment is
    one unreadable line and the value is kept again.

    The file is written only if, as opened, it is a regular file with one link;
    on POSIX also only if it is the edge's own and no one else may read it, and
    never through a symlink. On Windows there is no no-follow open and no owner
    or mode to check: the file's protection is its directory's.

    Keeping is best effort: a write that fails or is refused is logged and the
    edge carries on, since the commitment in the block is the record and the
    content only explains it.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = pathlib.Path(path)
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def keep(self, commitment: str, data: bytes) -> None:
        with self._lock:
            if commitment in self._seen:
                return
            line = json.dumps({"commitment": commitment,
                               "data": base64.urlsafe_b64encode(data).decode().rstrip("=")})
            try:
                self._append(line.encode() + b"\n")
            except (OSError, ValueError) as exc:  # ValueError: a path with a NUL
                logger.warning("content log %s: could not keep content: %s", self._path, exc)
                return
            self._seen.add(commitment)

    def _append(self, line: bytes) -> None:
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _NONBLOCK | _CLOEXEC
        fd = os.open(self._path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("not a regular file with one link")
            if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise OSError("not owner-only")
            if info.st_size:
                os.lseek(fd, -1, os.SEEK_END)
                if os.read(fd, 1) != b"\n":  # a write stopped part way
                    line = b"\n" + line
            if os.write(fd, line) != len(line):
                raise OSError("the line was written in part")
        finally:
            os.close(fd)


def committer_for(run: RunContext) -> Committer:
    """The committer an edge uses for *run*: keeping content when the run file
    names a content file."""
    if not isinstance(run, RunContext):
        raise ValueError("run must be a RunContext")
    log = ContentLog(run.content) if run.content is not None else None
    return Committer(run.commitment_key, keep=log.keep if log else None)


class EdgeChain:
    """One edge's chain within one run.

    ``append`` signs a block, checks it, hands it to *sink* and only then
    advances the chain, so a refused block leaves the chain as it was. If a
    sink raises, delivery is uncertain: the chain retains its last confirmed
    tip and refuses further writes, even if the sink actually failed before
    writing. A caller must investigate the sink rather than retry the same
    sequence position. Safe to call from several threads.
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
        self._delivery_uncertain = False

    @property
    def delivery_uncertain(self) -> bool:
        """Whether a sink failed without confirming whether it wrote a block."""
        return self._delivery_uncertain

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
            if self._delivery_uncertain:
                raise SinkDeliveryUncertainError(
                    "sink outcome uncertain; investigate before starting a new chain"
                )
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
                try:
                    self._sink(signed)
                except BaseException:
                    # A callable may have written before raising (e.g. fsync
                    # failed). Even a retry of identical bytes can duplicate
                    # this position. Do not infer rollback from an exception.
                    self._delivery_uncertain = True
                    raise
            self._seq += 1
            self._tip = digest
            if kind == "run_start":
                self.run_id = digest
            if kind == "run_end":
                self._ended = True
            return signed

    def heartbeat(
        self, peers: Mapping[str, str], ext: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        """Record the tips this edge has seen from its peers, and any *ext*
        values the edge states about itself (labelled ``asserted``)."""
        if not isinstance(peers, Mapping):
            raise ValueError("peers must be a mapping")
        ext = _ext(ext)
        body: dict[str, Any] = {"peers": dict(peers)}
        if ext:
            body["ext"] = ext
        return self.append("heartbeat", body, provenance=_asserted(ext))


def start_run(
    key: Ed25519PrivateKey,
    *,
    contract: str | None = None,
    manifest: str | None = None,
    sink: Sink | None = None,
    clock: Callable[[], int] | None = None,
    ext: Mapping[str, Any] | None = None,
    command: str | None = None,
) -> EdgeChain:
    """Open a run: the wrapper's chain, holding the run_start block.

    *contract* and *manifest* are the digests the run is bound to; *command* is a
    commitment to the agent's arguments (``Committer.json(argv)``). The run's id,
    which every other edge needs, is ``chain.run_id`` afterwards. *ext* holds
    what the wrapper states about itself, such as ``{"attestation": "none"}``,
    labelled ``asserted``.
    """
    chain = EdgeChain("wrapper", key, run_id=None, sink=sink, clock=clock)
    # Only None means "not bound": any other value is checked by the schema, so a
    # run can never start silently unbound to a contract it was given.
    bound = (("contract", contract), ("manifest", manifest), ("command", command))
    body: dict[str, Any] = {name: value for name, value in bound if value is not None}
    ext = _ext(ext)
    if ext:
        body["ext"] = ext
    chain.append("run_start", body, provenance=_asserted(ext))
    return chain


#: The ``ext`` member in which an edge states its attestation: ``none`` (keys
#: made on this machine for the run, nothing attested), ``software-only``, or a
#: platform such as ``tpm`` or ``sev-snp``. The edge's statement, not a proof.
ATTESTATION = "attestation"


def _ext(ext: Any) -> dict[str, Any] | None:
    """*ext* checked by the schema's rules for ``ext``, now: so a bad statement is
    refused where it is given, not in a heartbeat signed later on the edge's
    timer thread. Names of up to 64 identifier characters or ``~``, at most 32;
    each value an identifier, a commitment, a boolean or a count."""
    if ext is None:
        return None
    if not isinstance(ext, Mapping):
        raise ValueError("ext must be a mapping")
    if len(ext) > _EXT_MAX:
        raise ValueError(f"ext holds at most {_EXT_MAX} values")
    for name, value in ext.items():
        if not isinstance(name, str) or not _EXT_NAME.fullmatch(name):
            raise ValueError("an ext name is 1 to 64 of A-Z a-z 0-9 . _ : / @ + ~ -")
        if isinstance(value, bool):
            continue
        if isinstance(value, str):
            if _IDENTIFIER.fullmatch(value):
                continue
        elif isinstance(value, int) and 0 <= value <= _MAX_SAFE:
            continue
        raise ValueError(f"ext.{name} must be an identifier, a commitment, a boolean or a count")
    return dict(ext) or None


def _asserted(ext: Mapping[str, Any] | None) -> dict[str, str] | None:
    """Provenance for an edge's statements about itself: each one ``asserted``."""
    if not ext:
        return None
    return {"/body/ext/" + k.replace("~", "~0").replace("/", "~1"): "asserted" for k in ext}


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


class TipBoard:
    """Where the edges of one run share their tips: one file per edge in a
    directory, replaced atomically, so a heartbeat can name what the other edges
    had written by then. A tip is published only after its block is on disk."""

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        if not isinstance(directory, (str, os.PathLike)):
            raise ValueError("directory must be a str or os.PathLike")
        self.directory = pathlib.Path(directory)
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ValueError(f"cannot use tips directory {str(self.directory)!r}: {exc}") from exc

    def publish(self, edge: str, tip: str) -> None:
        if edge not in EDGES or not isinstance(tip, str) or not _DIGEST.fullmatch(tip):
            raise ValueError("publish takes an edge name and a block digest")
        target = self.directory / edge
        temporary = self.directory / f".{edge}.{os.getpid()}.{threading.get_ident()}"
        try:
            temporary.write_text(tip, encoding="ascii")
            os.replace(temporary, target)
        except OSError as exc:
            raise ValueError(f"cannot publish the {edge} tip: {exc}") from exc

    def read(self) -> dict[str, str]:
        """The tips published so far. A missing or unreadable tip is left out."""
        tips = {}
        for edge in EDGES:
            try:
                tip = (self.directory / edge).read_text(encoding="ascii")
            except (OSError, UnicodeError):
                continue
            if _DIGEST.fullmatch(tip):
                tips[edge] = tip
        return tips


class LiveEdge:
    """An edge's chain while its run is live.

    Writes a heartbeat after ``every_blocks`` blocks, and after ``every_seconds``
    without one (on a background thread), naming the tips the run's other edges
    have published. With no tip from the wrapper, its run_start (the run_id)
    stands in. Publishes this edge's own tip after each block.

    With the timer on, an edge with no blocks yet writes a heartbeat at once, so
    the record shows when it came up. ``close`` stops the timer and writes a last
    heartbeat, so the record shows the edge was alive until then.
    """

    def __init__(
        self,
        chain: EdgeChain,
        *,
        every_seconds: int = HEARTBEAT_EVERY_SECONDS,
        every_blocks: int = HEARTBEAT_EVERY_BLOCKS,
        tips: TipBoard | None = None,
        timer: bool = True,
        ext: Mapping[str, Any] | None = None,
    ) -> None:
        if not isinstance(chain, EdgeChain):
            raise ValueError("chain must be an EdgeChain")
        for name, value in (("every_seconds", every_seconds), ("every_blocks", every_blocks)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if tips is not None and not isinstance(tips, TipBoard):
            raise ValueError("tips must be a TipBoard or None")
        self.chain = chain
        # What the edge states about itself, carried by every heartbeat.
        self._ext = _ext(ext)
        self._every_seconds = every_seconds
        self._every_blocks = every_blocks
        self._tips = tips
        self._lock = threading.RLock()
        self._since_beat = 0
        self._last = time.monotonic()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._heartbeat_error_lock = threading.Lock()
        self._last_heartbeat_error: str | None = None
        if chain.tip is not None:
            self._publish()
        elif timer and not chain.ended:
            self._beat()
        if timer:
            self._thread = threading.Thread(
                target=self._run, name=f"heartbeat-{chain.edge}", daemon=True
            )
            self._thread.start()

    @property
    def last_heartbeat_error(self) -> str | None:
        """Most recent background heartbeat error, even after a successful retry.

        Reading the snapshot does not wait for a sink call to finish.
        """
        with self._heartbeat_error_lock:
            return self._last_heartbeat_error

    def append(
        self,
        kind: str,
        body: Mapping[str, Any],
        *,
        parents: Iterable[str] = (),
        provenance: Mapping[str, str] | None = None,
        duration_ms: int | None = None,
    ) -> dict[str, Any]:
        """As EdgeChain.append, then publish the tip and heartbeat if one is due."""
        with self._lock:
            block = self.chain.append(
                kind, body, parents=parents, provenance=provenance, duration_ms=duration_ms
            )
            self._last = time.monotonic()
            self._publish()
            if kind != "heartbeat" and not self.chain.ended:
                self._since_beat += 1
                if self._since_beat >= self._every_blocks:
                    self._beat()
            return block

    def update_ext(self, values: Mapping[str, Any]) -> None:
        """Change what the edge states about itself from the next heartbeat on
        (such as the policy bundle after a reload). Checked as ``ext`` is."""
        given = _ext(values) or {}
        with self._lock:
            self._ext = _ext({**(self._ext or {}), **given})

    def beat(self) -> dict[str, Any] | None:
        """Write a heartbeat now. None once the chain has ended."""
        with self._lock:
            return None if self.chain.ended else self._beat()

    def peers(self) -> dict[str, str]:
        """The other edges' tips, as a heartbeat would name them now."""
        tips = self._tips.read() if self._tips is not None else {}
        tips.pop(self.chain.edge, None)
        if "wrapper" not in tips and self.chain.edge != "wrapper" and self.chain.run_id:
            tips["wrapper"] = self.chain.run_id
        return tips

    def close(self) -> None:
        """Stop the timer and write a last heartbeat, unless the chain has ended."""
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join()
        self.beat()

    def _beat(self) -> dict[str, Any]:
        block = self.chain.heartbeat(self.peers(), self._ext)
        self._since_beat = 0
        self._last = time.monotonic()
        self._publish()
        return block

    def _publish(self) -> None:
        # The block is already written. A tip only lets other edges name it in
        # their heartbeats, so failing to share one is logged, not raised: the
        # caller must not treat a recorded block as unrecorded.
        if self._tips is not None and self.chain.tip is not None:
            try:
                self._tips.publish(self.chain.edge, self.chain.tip)
            except ValueError:
                logger.warning("could not share the %s tip", self.chain.edge, exc_info=True)

    def _run(self) -> None:
        while not self._stop.wait(
            max(0.0, self._every_seconds - (time.monotonic() - self._last))
        ):
            with self._lock:
                if self.chain.ended:
                    return
                if time.monotonic() - self._last >= self._every_seconds:
                    try:
                        self._beat()
                    except Exception as exc:
                        with self._heartbeat_error_lock:
                            self._last_heartbeat_error = str(exc) or type(exc).__name__
                        logger.warning("background heartbeat failed for %s", self.chain.edge,
                                       exc_info=True)
                        if self.chain.delivery_uncertain:
                            # Retrying a sink with an unknown outcome could
                            # reuse a sequence position. Stop visibly instead.
                            return
                        # Other failures occurred before delivery; wait a full
                        # interval before trying again rather than spin.
                        self._last = time.monotonic()


def open_edge(
    run: RunContext,
    edge: str,
    *,
    sink: Sink | None = None,
    clock: Callable[[], int] | None = None,
    timer: bool = True,
    ext: Mapping[str, Any] | None = None,
) -> LiveEdge:
    """The live chain of *edge* in the run the wrapper described in *run*: blocks
    to ``run.blocks`` (or *sink*), heartbeats on its settings, tips shared in
    ``run.tips``. Every heartbeat carries *ext*, what the edge states about
    itself (such as its attestation), labelled ``asserted``."""
    if not isinstance(run, RunContext):
        raise ValueError("run must be a RunContext")
    chain = EdgeChain(
        edge,
        run.edge_key,
        run_id=run.run_id,
        sink=sink if sink is not None else JsonlSink(run.blocks),
        clock=clock,
    )
    return LiveEdge(
        chain,
        every_seconds=run.every_seconds,
        every_blocks=run.every_blocks,
        tips=TipBoard(run.tips) if run.tips is not None else None,
        timer=timer,
        ext=ext,
    )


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
