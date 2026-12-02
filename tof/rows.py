"""Field tables for the simulation-debug statements.

One `RowSpec` per statement drives both the parser and the emitter, so field names, order, and value syntax cannot
drift between them. Optional fields appear in the fixed order of the table; a repeated or reordered field fails.
Codecs raise `ValueError` with a plain message; the parser attaches the line number.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from tof._text import _hex, _is_quoted, _quote, _quote_always, _quote_path, _Tokens, _unquote
from tof.models import (
    ArtifactDigest,
    Bit,
    CaptureFormat,
    DesignFact,
    DesignView,
    DivergeAlign,
    DivergenceFact,
    DivergeOnly,
    DivergeResult,
    DriverFact,
    DriverInput,
    DriverKind,
    Edge,
    Guard,
    InputRole,
    LaneState,
    MeasureFact,
    MemReadFact,
    MemWriteFact,
    NodeRef,
    NoLoadFact,
    Phase,
    QueryFact,
    QueryMatch,
    QueryObligation,
    QueryTransition,
    ReadDuringWrite,
    RunFact,
    RunSide,
    SdfArcFact,
    SdfCheckFact,
    SdfCheckKind,
    SdfCorner,
    Status,
    TimeUnit,
    TimingResult,
    TraceBoundary,
    TraceCandidate,
    TraceFact,
    Truth,
    ValueCheck,
    XClass,
    XClassFact,
    XWitness,
    YesNo,
    literal_values,
)

# --------------------------------------------------------------------------- codecs


@dataclass(frozen=True)
class Codec:
    read: Callable[[_Tokens], Any]
    write: Callable[[Any], str]


def _bare(t: _Tokens, label: str) -> str:
    tok = t.next()
    if _is_quoted(tok):
        raise ValueError(f"{label} must be a bareword, got quoted {_unquote(tok)!r}")
    return tok


def _read_uint(t: _Tokens) -> int:
    raw = _unquote(t.next())
    if not (raw.isascii() and raw.isdigit()):
        raise ValueError(f"expected a non-negative decimal integer, got '{raw}'")
    return int(raw)


def _read_span(t: _Tokens) -> tuple[int, int]:
    raw = _unquote(t.next())
    lo, sep, hi = raw.partition("-")
    if not (sep and lo.isdigit() and hi.isdigit()):
        raise ValueError(f"expected <lo>-<hi> decimal ticks, got '{raw}'")
    if int(hi) < int(lo):
        raise ValueError(f"span hi < lo in '{raw}'")
    return int(lo), int(hi)


def _read_slice(t: _Tokens) -> tuple[int, int]:
    raw = _unquote(t.next())
    m = re.fullmatch(r"\[(\d+):(\d+)\]", raw)
    if m is None:
        raise ValueError(f"expected slice [msb:lsb], got '{raw}'")
    return int(m.group(1)), int(m.group(2))


def _read_hex(t: _Tokens) -> int:
    raw = _unquote(t.next())
    if not re.fullmatch(r"0x[0-9a-fA-F]+", raw):
        raise ValueError(f"expected 0x-prefixed hex, got '{raw}'")
    return int(raw, 16)


def _read_text(t: _Tokens) -> str:
    tok = t.next()
    if not _is_quoted(tok):
        raise ValueError(f"expected a quoted string, got '{tok}'")
    return _unquote(tok)


def _read_probability(t: _Tokens) -> float:
    raw = _unquote(t.next())
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"expected a number in [0,1], got '{raw}'") from exc


def _read_artifact(t: _Tokens) -> ArtifactDigest:
    path = _unquote(t.next())
    if t.next() != "sha256":
        raise ValueError(f"artifact {path!r} must be followed by 'sha256 <64 hex>'")
    digest = _unquote(t.next())
    try:
        return ArtifactDigest(path=path, sha256=digest)
    except ValueError as exc:
        raise ValueError(f"artifact sha256 must be 64 hex digits, got '{digest}'") from exc


def _read_pairs(t: _Tokens) -> list[tuple[str, str]]:
    raw = _unquote(t.next())
    pairs = []
    for part in raw.split(","):
        name, sep, value = part.partition("=")
        if not sep:
            raise ValueError(f"expected name=value pairs separated by ',', got '{raw}'")
        pairs.append((name, value))
    return pairs


def _read_node(t: _Tokens) -> NodeRef:
    raw = _bare(t, "node ref")
    kind, sep, name = raw.partition(":")
    if not sep or not name:
        raise ValueError(f"node ref requires kind:name, got '{raw}'")
    return NodeRef(kind=kind, name=name)


def enum_codec(alias, label: str) -> Codec:
    allowed = literal_values(alias)

    def read(t: _Tokens) -> str:
        raw = _unquote(t.next())
        if raw not in allowed:
            raise ValueError(f"unknown {label} '{raw}'; expected one of {', '.join(allowed)}")
        return raw

    return Codec(read, str)


REF = Codec(lambda t: _bare(t, "id"), str)
ATOM = Codec(lambda t: _unquote(t.next()), _quote)
PATH = Codec(lambda t: _unquote(t.next()), _quote_path)
TEXT = Codec(_read_text, _quote_always)
UINT = Codec(_read_uint, str)
SPAN = Codec(_read_span, lambda v: f"{v[0]}-{v[1]}")
SLICE = Codec(_read_slice, lambda v: f"[{v[0]}:{v[1]}]")
HEX = Codec(_read_hex, _hex)
BARE = Codec(lambda t: _bare(t, "value"), str)
PROBABILITY = Codec(_read_probability, repr)
ARTIFACT = Codec(_read_artifact, lambda a: f"{_quote_path(a.path)} sha256 {a.sha256}")
PAIRS = Codec(_read_pairs, lambda v: ",".join(f"{k}={x}" for k, x in v))
NODE = Codec(_read_node, str)
PHASE = enum_codec(Phase, "phase")
EDGE = enum_codec(Edge, "edge")


def quote_value(value: str) -> str:
    """Measurement values keep their bytes; quote only what the lexer would split or `@` would swallow."""
    if value == "" or value == "@" or any(c in value for c in ' \t"\n'):
        return _quote_always(value)
    return value


# --------------------------------------------------------------------------- specs


@dataclass(frozen=True)
class F:
    """One field. `kw=None` is positional (read before any keyword). `kw='*'` reads free `<key> <value>` pairs."""

    kw: str | None
    attr: str
    codec: Codec = BARE
    required: bool = False
    multi: bool = False
    ref: str | None = None  # name of the kind set the value must resolve to (see REF_KINDS)


@dataclass(frozen=True)
class ChildSpec:
    keyword: str
    model: type[BaseModel]
    attr: str
    fields: tuple[F, ...]


@dataclass(frozen=True)
class RowSpec:
    keyword: str
    model: type[BaseModel]
    doc_attr: str
    fields: tuple[F, ...]
    children: tuple[ChildSpec, ...] = ()
    fail_only: bool = True
    evidence: bool = True

    def child(self, keyword: str) -> ChildSpec | None:
        return next((c for c in self.children if c.keyword == keyword), None)


def _completeness() -> tuple[F, ...]:
    return (
        F("status", "status", enum_codec(Status, "status")),
        F("reason", "reason", ATOM),
        F("truncated", "truncated", UINT),
    )


def _sample() -> tuple[F, ...]:
    return (
        F("signal", "signal", ATOM, required=True),
        F("slice", "bit_slice", SLICE),
        F("tick", "tick", UINT, required=True),
        F("phase", "phase", PHASE, required=True),
    )


GUARD = ChildSpec(
    "guard",
    Guard,
    "guards",
    (
        F(None, "index", UINT),
        F("text", "text", TEXT, required=True),
        F("truth", "truth", enum_codec(Truth, "guard truth"), required=True),
    ),
)

RUN = RowSpec(
    "run",
    RunFact,
    "runs",
    (
        F(None, "run_id", REF),
        F("capture", "capture", ARTIFACT, required=True),
        F("format", "format", enum_codec(CaptureFormat, "capture format"), required=True),
        F("timescale", "timescale", BARE, required=True),
        F("window", "window", SPAN),
        F("scope", "scope", ATOM),
        F("simulator", "simulator", ATOM),
        F("version", "version", ATOM),
        F("seed", "seed", ATOM),
        F("design", "design", REF, ref="design"),
    ),
    fail_only=False,
    evidence=False,
)

DESIGN = RowSpec(
    "design",
    DesignFact,
    "designs",
    (
        F(None, "design_id", REF),
        F("view", "view", enum_codec(DesignView, "design view"), required=True),
        F("top", "top", BARE, required=True),
        F("artifact", "artifacts", ARTIFACT, required=True, multi=True),
        F("define", "defines", BARE, multi=True),
        F("incdir", "incdirs", PATH, multi=True),
        F("celllib", "celllibs", ARTIFACT, multi=True),
    ),
    fail_only=False,
    evidence=False,
)

TRACE = RowSpec(
    "trace",
    TraceFact,
    "traces",
    (
        F(None, "trace_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        F("root", "root", ATOM, required=True),
        F("slice", "bit_slice", SLICE),
        F("tick", "tick", UINT, required=True),
        F("phase", "phase", PHASE, required=True),
        F("boundary", "boundary", enum_codec(TraceBoundary, "trace boundary"), required=True),
        F("stop", "stop", BARE, required=True),
        F("collapsed", "collapsed", UINT),
        F("budget", "budget", UINT),
        *_completeness(),
    ),
    children=(
        ChildSpec(
            "candidate",
            TraceCandidate,
            "candidates",
            (
                F(None, "signal", ATOM),
                F("slice", "bit_slice", SLICE),
                F("tick", "tick", UINT, required=True),
                F("phase", "phase", PHASE, required=True),
            ),
        ),
    ),
)

DRIVER = RowSpec(
    "driver",
    DriverFact,
    "drivers",
    (
        F(None, "driver_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        *_sample(),
        F("kind", "kind", enum_codec(DriverKind, "driver kind"), required=True),
        F("value", "value", BARE, required=True),
        F("check", "check", enum_codec(ValueCheck, "check"), required=True),
        F("computed", "computed", BARE),
        F("clock", "clock", ATOM),
        F("edge", "edge", EDGE),
        F("branch", "branch", TEXT),
        F("dropped", "dropped", UINT),
        F("cell", "cell", ATOM),
        F("celltype", "celltype", ATOM),
        F("function", "function", TEXT),
        F("parent", "parent", REF, ref="evidence"),
        *_completeness(),
        F("end_line", "end_line", UINT),
    ),
    children=(
        ChildSpec(
            "input",
            DriverInput,
            "inputs",
            (
                F(None, "signal", ATOM),
                F("slice", "bit_slice", SLICE),
                F("role", "role", enum_codec(InputRole, "input role"), required=True),
                F("value", "value", BARE, required=True),
                F("tick", "tick", UINT, required=True),
                F("phase", "phase", PHASE, required=True),
            ),
        ),
        GUARD,
    ),
)

NOLOAD = RowSpec(
    "noload",
    NoLoadFact,
    "noloads",
    (
        F(None, "noload_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        F("signal", "signal", ATOM, required=True),
        F("slice", "bit_slice", SLICE),
        F("site", "site", REF, required=True, ref="site"),
        F("edge_tick", "edge_tick", UINT, required=True),
        F("clock", "clock", ATOM),
        F("edge", "edge", EDGE),
        F("failed", "failed", UINT, required=True),
        F("passed", "passed", UINT, required=True),
        F("unknown", "unknown", UINT, required=True),
        F("total", "total", UINT, required=True),
        F("distance", "distance", UINT),
        F("blocking", "blocking", UINT),
        *_completeness(),
    ),
    children=(GUARD,),
)

DIVERGE = RowSpec(
    "diverge",
    DivergenceFact,
    "divergences",
    (
        F(None, "diverge_id", REF),
        F("a", "a", REF, required=True, ref="run"),
        F("b", "b", REF, required=True, ref="run"),
        F("align", "align", enum_codec(DivergeAlign, "align"), required=True),
        F("signal", "signal", ATOM),
        F("slice", "bit_slice", SLICE),
        F("tick", "tick", UINT),
        F("a_tick", "a_tick", UINT),
        F("b_tick", "b_tick", UINT),
        F("transfer", "transfer", UINT),
        F("a_events", "a_events", UINT),
        F("b_events", "b_events", UINT),
        F("a_value", "a_value", BARE),
        F("b_value", "b_value", BARE),
        F("result", "result", enum_codec(DivergeResult, "diverge result"), required=True),
        F("window", "window", SPAN),
        F("a_bounds", "a_bounds", SPAN, required=True),
        F("b_bounds", "b_bounds", SPAN, required=True),
        F("signal_count", "signal_count", UINT, required=True),
        *_completeness(),
    ),
    children=(
        ChildSpec(
            "only",
            DivergeOnly,
            "only",
            (F(None, "side", enum_codec(RunSide, "run side")), F(None, "signal", ATOM)),
        ),
    ),
)

XCLASS = RowSpec(
    "xclass",
    XClassFact,
    "xclasses",
    (
        F(None, "xclass_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        F("signal", "signal", ATOM, required=True),
        F("slice", "bit_slice", SLICE),
        F("bit", "bit", UINT, required=True),
        F("tick", "tick", UINT, required=True),
        F("phase", "phase", PHASE, required=True),
        F("class", "x_class", enum_codec(XClass, "x class"), required=True),
        F("proven", "proven", enum_codec(Bit, "proven value")),
        F("cuts", "cuts", UINT),
        F("nodes", "nodes", UINT),
        F("vars", "vars", UINT),
        F("seed", "seed", ATOM),
        F("limits", "limits", PAIRS),
        *_completeness(),
    ),
    children=(
        ChildSpec(
            "witness",
            XWitness,
            "witnesses",
            (
                F(None, "ordinal", UINT),
                F("yields", "yields", enum_codec(Bit, "witness value"), required=True),
                F("assign", "assign", PAIRS, required=True),
            ),
        ),
    ),
)

MEMREAD = RowSpec(
    "memread",
    MemReadFact,
    "memreads",
    (
        F(None, "memread_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        F("signal", "signal", ATOM, required=True),
        F("tick", "tick", UINT, required=True),
        F("phase", "phase", PHASE, required=True),
        F("accept", "accept", UINT, required=True),
        F("address", "address", HEX, required=True),
        F("latency", "latency", UINT, required=True),
        F("rdw", "rdw", enum_codec(ReadDuringWrite, "read-during-write mode")),
        F("recorded", "recorded", BARE, required=True),
        F("rebuilt", "rebuilt", BARE),
        F("check", "check", enum_codec(ValueCheck, "check"), required=True),
        *_completeness(),
    ),
)

MEMWRITE = RowSpec(
    "memwrite",
    MemWriteFact,
    "memwrites",
    (
        F(None, "memwrite_id", REF),
        F("read", "read", REF, required=True, ref="memread"),
        F("run", "run", REF, required=True, ref="run"),
        F("lane", "lane", UINT, required=True),
        F("state", "state", enum_codec(LaneState, "lane state"), required=True),
        F("port", "port", ATOM),
        F("edge_tick", "edge_tick", UINT),
        F("address", "address", HEX),
        F("data", "data", BARE),
        F("alias", "alias", enum_codec(YesNo, "alias flag")),
        *_completeness(),
    ),
)


def _timing_tail() -> tuple[F, ...]:
    return (
        F("unit", "unit", enum_codec(TimeUnit, "time unit"), required=True),
        F("corner", "corner", enum_codec(SdfCorner, "SDF corner"), required=True),
        F("sdf", "sdf", ARTIFACT, required=True),
    )


SDFCHECK = RowSpec(
    "sdfcheck",
    SdfCheckFact,
    "sdfchecks",
    (
        F(None, "sdfcheck_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        F("check", "check", enum_codec(SdfCheckKind, "SDF check"), required=True),
        F("instance", "instance", ATOM, required=True),
        F("pin", "pin", ATOM, required=True),
        F("ref_pin", "ref_pin", ATOM),
        F("ref_tick", "ref_tick", UINT, required=True),
        F("data_tick", "data_tick", UINT, required=True),
        F("separation", "separation", BARE),
        F("limit", "limit", BARE, required=True),
        F("slack", "slack", BARE),
        *_timing_tail(),
        F("result", "result", enum_codec(TimingResult, "timing result"), required=True),
        *_completeness(),
    ),
)

SDFARC = RowSpec(
    "sdfarc",
    SdfArcFact,
    "sdfarcs",
    (
        F(None, "sdfarc_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        F("instance", "instance", ATOM, required=True),
        F("from", "from_pin", ATOM, required=True),
        F("to", "to_pin", ATOM, required=True),
        F("edge", "edge", EDGE),
        F("in_tick", "in_tick", UINT, required=True),
        F("out_tick", "out_tick", UINT),
        F("delay", "delay", BARE, required=True),
        F("observed", "observed", BARE),
        *_timing_tail(),
        F("result", "result", enum_codec(ValueCheck, "arc result"), required=True),
        *_completeness(),
    ),
)


def _obligation(keyword: str, attr: str) -> ChildSpec:
    return ChildSpec(
        keyword,
        QueryObligation,
        attr,
        (F("start", "start", UINT, required=True), F("deadline", "deadline", UINT, required=True)),
    )


QUERY = RowSpec(
    "query",
    QueryFact,
    "queries",
    (
        F(None, "query_id", REF),
        F("run", "run", REF, required=True, ref="run"),
        F("expr", "expr", TEXT, required=True),
        F("window", "window", SPAN, required=True),
        F("clock", "clock", ATOM),
        F("edge", "edge", EDGE),
        F("count", "count", UINT),
        F("uncertain", "uncertain", enum_codec(YesNo, "uncertain flag")),
        *_completeness(),
    ),
    children=(
        ChildSpec("match", QueryMatch, "matches", (F(None, "tick", UINT), F("value", "value", BARE, required=True))),
        ChildSpec(
            "transition",
            QueryTransition,
            "transitions",
            (
                F(None, "from_state", ATOM),
                F(None, "to_state", ATOM),
                F("first", "first", UINT, required=True),
                F("count", "count", UINT, required=True),
            ),
        ),
        _obligation("violation", "violations"),
        _obligation("pending", "pending"),
    ),
)

MEASURE = RowSpec(
    "measure",
    MeasureFact,
    "measures",
    (
        F(None, "measure_id", REF),
        F("kind", "kind", BARE, required=True),
        F("subject", "subject", ATOM, required=True),
        F("run", "run", REF, ref="run"),
        F("corner", "corner", ATOM),
        F("*", "values"),
        F("artifact", "artifacts", ARTIFACT, multi=True),
        *_completeness(),
    ),
    fail_only=False,
)

ROW_SPECS: tuple[RowSpec, ...] = (
    DESIGN,
    RUN,
    DIVERGE,
    TRACE,
    DRIVER,
    NOLOAD,
    XCLASS,
    MEMREAD,
    MEMWRITE,
    SDFCHECK,
    SDFARC,
    QUERY,
    MEASURE,
)
SPEC_BY_KEYWORD = {s.keyword: s for s in ROW_SPECS}
CHILD_KEYWORDS = frozenset({c.keyword for s in ROW_SPECS for c in s.children} | {"ambiguous"})

# Kinds an id reference may resolve to. `evidence` is every row a claim may cite.
EVIDENCE_KINDS = frozenset({"evidence", "coverage", "regview"} | {s.keyword for s in ROW_SPECS if s.evidence})
REF_KINDS: dict[str, frozenset[str]] = {
    "evidence": EVIDENCE_KINDS,
    "run": frozenset({"run"}),
    "design": frozenset({"design"}),
    "memread": frozenset({"memread"}),
    "site": frozenset({"driver", "evidence"}),
}


def id_attr(spec: RowSpec) -> str:
    return spec.fields[0].attr


# --------------------------------------------------------------------------- read / write


def read_fields(t: _Tokens, fields: tuple[F, ...], stmt: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for f in fields:
        if f.kw is None:
            out[f.attr] = f.codec.read(t)
    keyed = [f for f in fields if f.kw is not None]
    keywords = {f.kw for f in keyed}
    pos = 0
    while t.peek() is not None:
        pos = _read_one(t, keyed, keywords, pos, out, stmt)
    missing = [f.kw for f in keyed if f.required and f.attr not in out]
    if missing:
        raise ValueError(f"{stmt} missing required '{missing[0]}'")
    return out


def _read_one(t: _Tokens, keyed: list[F], keywords: set[str], pos: int, out: dict, stmt: str) -> int:
    tok = t.peek()
    j = next((i for i in range(pos, len(keyed)) if keyed[i].kw == tok), None)
    if j is not None:
        f = keyed[j]
        t.next()
        value = f.codec.read(t)
        if f.multi:
            out.setdefault(f.attr, []).append(value)
            return j
        out[f.attr] = value
        return j + 1
    wild = next((i for i in range(pos, len(keyed)) if keyed[i].kw == "*"), None)
    if wild is not None and tok not in keywords and not _is_quoted(tok):
        t.next()
        out.setdefault(keyed[wild].attr, []).append((tok, _unquote(t.next())))
        return wild
    if tok in keywords:
        raise ValueError(f"{stmt} attribute '{tok}' is repeated or out of order")
    raise ValueError(f"unexpected {stmt} attribute '{_unquote(tok)}'")


def write_fields(model: BaseModel, fields: tuple[F, ...]) -> list[str]:
    parts: list[str] = []
    for f in fields:
        value = getattr(model, f.attr)
        if f.kw is None:
            parts.append(f.codec.write(value))
        elif value is None or (isinstance(value, list) and not value):
            continue
        elif f.kw == "*":
            parts.extend(f"{k} {quote_value(v)}" for k, v in value)
        else:
            parts.extend(f"{f.kw} {f.codec.write(v)}" for v in (value if f.multi else [value]))
    return parts


__all__ = [
    "CHILD_KEYWORDS",
    "EVIDENCE_KINDS",
    "NODE",
    "PROBABILITY",
    "REF_KINDS",
    "ROW_SPECS",
    "SPAN",
    "SPEC_BY_KEYWORD",
    "ChildSpec",
    "RowSpec",
    "id_attr",
    "quote_value",
    "read_fields",
    "write_fields",
]
