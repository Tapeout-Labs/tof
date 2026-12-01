from __future__ import annotations

from pydantic import ValidationError

from tof import rows as _rows
from tof._text import TofParseError, _is_quoted, _lex, _Tokens, _unquote
from tof.models import (
    MAPPING_RELATIONS,
    TOF_EXTRACTOR,
    TOF_VERSION,
    AccessType,
    AddressRegion,
    ArtifactDigest,
    AssertionRef,
    Bind,
    BindCandidate,
    BindTrust,
    BusDirection,
    BusInterface,
    ClaimFact,
    Clock,
    ClockDomain,
    Cluster,
    ConnectionStyle,
    CoverageFact,
    CoverageMetric,
    DriverFact,
    Enumeration,
    EnumUsage,
    Event,
    EvidenceFact,
    FailSnapshot,
    Field,
    FieldAccess,
    FileRef,
    FileSet,
    Finding,
    FindingSeverity,
    FirmwareDefine,
    Interrupt,
    InterruptMapping,
    IpInstance,
    IpSnapshot,
    MappingMethod,
    MemWriteFact,
    Mode,
    ModuleInstantiation,
    NodeKind,
    NodeRef,
    OmittedFact,
    Parameter,
    Phase,
    Port,
    PortConnection,
    PortDirection,
    PortTiming,
    Protocol,
    ProtocolSignal,
    ProtocolSignalOn,
    Provenance,
    Register,
    RegisterAccess,
    RegisterBlock,
    RegisterViewFact,
    Reset,
    ResetPolarity,
    SignalPresence,
    SocSnapshot,
    TapeoutDocument,
    Ticket,
    TimingEdge,
    TimingKind,
    TraceFact,
    TypedExtension,
    VerificationPlanItem,
    WaveSample,
    check_bind_candidates,
    literal_values,
    phase_key,
    require_identifier,
)

_EVENT_SEVERITY = frozenset({"error", "fatal", "warning"})
_FAIL_STAGE = frozenset({"compile", "elab", "sim"})
_BLAME_KIND = frozenset({"rtl", "tb", "env", "insufficient_evidence"})
_TICKET_OWNER = frozenset({"design", "dv", "infra"})
_FAIL_STATEMENTS = frozenset(
    {
        "event",
        "wave",
        "ticket",
        "cluster",
        "file",
        "fileset",
        "ext",
        "finding",
        "bind",
        "claim",
        "evidence",
        "coverage",
        "regview",
        "omitted",
    }
    | set(_rows.SPEC_BY_KEYWORD)
)
_TRUST_TIERS = frozenset(t.value for t in BindTrust)
_VALIDITY = frozenset(
    {
        "supported",
        "refuted",
        "inconclusive",
        "stale",
        "conflicted",
        "unresolved",
        "insufficient_evidence",
        "blocked_by_policy",
        "unavailable_capability",
    }
)
_PROVENANCE = frozenset(
    {
        "deterministic_observation",
        "human_assertion",
        "agent_inference",
        "derived_analysis",
    }
)


def _enum(line_no: int, token: str, cls, label: str):
    raw = _unquote(token)
    try:
        return cls(raw)
    except ValueError as exc:
        raise TofParseError(line_no, f"unknown {label} '{raw}'") from exc


def _ref_id(line_no: int, token: str, label: str) -> str:
    """Object ids are barewords. A quoted id cannot be emitted back, so it is rejected here."""
    if _is_quoted(token):
        raise TofParseError(line_no, f"{label} id must be a bareword, got quoted {_unquote(token)!r}")
    return token


def _literal(line_no: int, token: str, alias, label: str) -> str:
    raw = _unquote(token)
    if raw not in literal_values(alias):
        raise TofParseError(line_no, f"unknown {label} '{raw}'")
    return raw


def _phase(line_no: int, token: str) -> str:
    return _literal(line_no, token, Phase, "phase")


def _parse_cite(line_no: int, t: _Tokens) -> tuple[str, str | None, int | None, int | None, str | None]:
    """`path:line`, or `wave <sig> time <t>[-<hi>] [phase at|pre]`. Returns the cite text and the wave fields."""
    if t.peek() != "wave":
        cite = _unquote(t.next())
        if ":" not in cite:
            raise TofParseError(line_no, "evidence cite requires path:line or wave <sig> time <n>")
        _, _, tail = cite.rpartition(":")
        if not tail.isdigit() or int(tail) < 1:
            raise TofParseError(line_no, "evidence cite line must be >= 1")
        return cite, None, None, None, None
    t.next()
    signal = _unquote(t.next())
    t.expect("time")
    time, time_hi = _parse_time_span(line_no, t.next())
    phase = None
    if t.peek() == "phase":
        t.next()
        phase = _phase(line_no, t.next())
    span = str(time) if time_hi is None else f"{time}-{time_hi}"
    cite = f"wave {signal} time {span}" + ("" if phase is None else f" phase {phase}")
    return cite, signal, time, time_hi, phase


def _build_bind(line_no: int, **fields) -> Bind:
    try:
        return Bind(**fields)
    except ValidationError as exc:
        raise TofParseError(line_no, _validation_message(exc)) from exc


def _parse_hex(line_no: int, token: str) -> int:
    t = _unquote(token)
    if not t.startswith("0x"):
        raise TofParseError(line_no, f"expected 0x-prefixed hex, got '{t}'")
    try:
        return int(t, 16)
    except ValueError as exc:
        raise TofParseError(line_no, f"invalid hex '{t}'") from exc


def _parse_int(line_no: int, token: str) -> int:
    t = _unquote(token)
    try:
        return int(t, 0)
    except ValueError as exc:
        raise TofParseError(line_no, f"invalid integer '{t}'") from exc


def _parse_time_span(line_no: int, token: str) -> tuple[int, int | None]:
    """`<t>` or `<lo>-<hi>` on the run's decimal time base. hi < lo is malformed, not a reversed window."""
    t = _unquote(token)
    if "-" not in t:
        return _parse_int(line_no, t), None
    lo_s, _, hi_s = t.partition("-")
    if not (lo_s.isdigit() and hi_s.isdigit()):
        raise TofParseError(line_no, f"wave window must be <lo>-<hi> decimal integers, got '{t}'")
    lo, hi = int(lo_s), int(hi_s)
    if hi < lo:
        raise TofParseError(line_no, f"wave window hi < lo in '{t}'")
    return lo, hi


def _parse_metric(line_no: int, token: str) -> tuple[int, int]:
    """`<hit>/<total>` decimal; 0 <= hit <= total."""
    t = _unquote(token)
    hit_s, sep, total_s = t.partition("/")
    if not sep or not hit_s.isdigit() or not total_s.isdigit():
        raise TofParseError(line_no, f"coverage metric must be <hit>/<total>, got '{t}'")
    hit, total = int(hit_s), int(total_s)
    if hit > total:
        raise TofParseError(line_no, f"coverage metric hit > total in '{t}'")
    return hit, total


def _parse_bitrange(line_no: int, token: str) -> tuple[int, int]:
    """Parse '[msb:lsb]' -> (lsb, width)."""
    t = _unquote(token)
    if not (t.startswith("[") and t.endswith("]") and ":" in t):
        raise TofParseError(line_no, f"expected bitrange [msb:lsb], got '{t}'")
    inner = t[1:-1]
    msb_s, lsb_s = inner.split(":", 1)
    try:
        msb, lsb = int(msb_s), int(lsb_s)
    except ValueError as exc:
        raise TofParseError(line_no, f"invalid bitrange '{t}'") from exc
    if msb < lsb:
        raise TofParseError(line_no, f"bitrange msb<lsb in '{t}'")
    return lsb, msb - lsb + 1


def _split_source(line_no: int, tokens: list[str]) -> tuple[list[str], list[Provenance]]:
    sources: list[Provenance] = []
    body = list(tokens)
    while len(body) >= 2 and body[-2] == "@":
        tail_tok = body[-1]
        artifact, line = _unquote(tail_tok), None
        if not _is_quoted(tail_tok) and ":" in artifact:
            head, tail = artifact.rsplit(":", 1)
            if tail.isdigit():
                n = int(tail)
                if n < 1:
                    raise TofParseError(line_no, f"cite line must be >= 1, got {n}")
                artifact, line = head, n
        sources.insert(0, Provenance(artifact=artifact, line=line, extractor=TOF_EXTRACTOR))
        body = body[:-2]
    return body, sources


class TofParser:
    def __init__(self, text: str) -> None:
        self._lines = text.splitlines()
        self._doc: TapeoutDocument | None = None
        self._fail: FailSnapshot | None = None

    def parse(self) -> TapeoutDocument:
        version, subject_kind, subject_name, revision, top, seed, stage, tool, start_idx = self._parse_header()
        ip: IpSnapshot | None = None
        soc: SocSnapshot | None = None
        fail: FailSnapshot | None = None
        binds: list[Bind] = []
        findings: list[Finding] = []
        self._claims: list[ClaimFact] = []
        self._evidence: list[EvidenceFact] = []
        self._coverage: list[CoverageFact] = []
        self._regviews: list[RegisterViewFact] = []
        self._omitted: list[OmittedFact] = []
        # id -> declaring line, for duplicate detection; (line, who, id) references resolved after the body.
        self._declared_ids: dict[str, int] = {}
        self._claim_ids: dict[str, int] = {}
        self._declared_kinds: dict[str, str] = {}
        self._omitted_refs: set[tuple[str, str]] = set()
        self._id_refs: list[tuple[int, str, str, str]] = []
        self._rows: dict[str, list] = {spec.doc_attr: [] for spec in _rows.ROW_SPECS}
        self._row_index: dict[str, tuple[int, object]] = {}
        self._open: _PendingRow | _BindParent | None = None
        if subject_kind == "ip":
            ip = IpSnapshot(name=subject_name or "", version=revision)
            soc = SocSnapshot()
        elif subject_kind == "soc":
            soc = SocSnapshot()
        else:
            fail = FailSnapshot(test=subject_name or "", revision=revision, seed=seed, stage=stage, tool=tool)
        self._fail = fail

        last_register: Register | None = None
        last_field: Field | None = None
        self._pending_aliases: list[tuple[str, str]] = []
        for idx in range(start_idx, len(self._lines)):
            raw = self._lines[idx]
            line_no = idx + 1
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue

            body_tokens, sources = _split_source(line_no, _lex(line_no, raw.strip()))
            if not body_tokens:
                continue
            keyword = body_tokens[0]

            if keyword in _rows.CHILD_KEYWORDS:
                self._attach_child(line_no, raw, keyword, body_tokens, sources)
                continue
            self._close_open()

            if subject_kind == "fail" and keyword not in _FAIL_STATEMENTS:
                raise TofParseError(line_no, f"unknown statement '{keyword}'")

            if keyword in ("enum", "field"):
                last_field = self._attach_register_child(line_no, raw, body_tokens, sources, last_register, last_field)
                continue

            last_register = None
            last_field = None
            handler = self._dispatch(keyword)
            if handler is None:
                raise TofParseError(line_no, f"unknown statement '{keyword}'")
            result = handler(line_no, body_tokens, sources, ip, soc, binds, findings)
            if isinstance(result, Register):
                last_register = result

        self._close_open()
        self._apply_pending_aliases(ip, soc)
        binds[:] = _dedupe_binds(binds)
        self._resolve_ids()
        self._check_rows()

        if subject_kind == "ip" and soc is not None and _soc_is_empty(soc):
            soc = None

        self._doc = TapeoutDocument(
            version=version,
            subject_kind=subject_kind,
            subject_name=subject_name,
            revision=revision,
            top=top,
            ip=ip,
            soc=soc,
            fail=fail,
            binds=binds,
            findings=findings,
            claims=self._claims,
            evidence=self._evidence,
            coverage=self._coverage,
            regviews=self._regviews,
            omitted=self._omitted,
            **self._rows,
        )
        return self._doc

    def _declare_id(self, line_no: int, kind: str, ident: str) -> None:
        prior = self._declared_ids.get(ident)
        if prior is not None:
            raise TofParseError(line_no, f"duplicate {kind} id '{ident}' (first declared on line {prior})")
        self._declared_ids[ident] = line_no
        self._declared_kinds[ident] = kind

    def _refer(self, line_no: int, who: str, ident: str, ref: str = "evidence") -> None:
        self._id_refs.append((line_no, who, ident, ref))

    def _resolve_ids(self) -> None:
        """Every reference must land on a declared id of an accepted kind, or on an `omitted <kind>:<id>` row.

        Not retrieved must never look like does-not-exist: a filtered export lists `omitted evidence:<id>`.
        Evidence references accept every evidence kind (`evidence`, `coverage`, `regview`, and the analysis rows);
        `run`, `design`, `read`, and `site` references accept only their own kinds.
        """
        for line_no, who, ident, ref in self._id_refs:
            kinds = _rows.REF_KINDS[ref]
            declared = self._declared_kinds.get(ident)
            if declared in kinds or any((k, ident) in self._omitted_refs for k in kinds):
                continue
            if declared is not None:
                raise TofParseError(
                    line_no,
                    f"{who} references {ref} id '{ident}' but line {self._declared_ids[ident]} declares it as {declared}",
                )
            raise TofParseError(
                line_no,
                f"{who} references {ref} id '{ident}' that is neither declared nor listed as omitted",
            )

    # ------------------------------------------------------------------ simulation-debug rows

    def _attach_register_child(self, line_no, raw, tokens, sources, register, field) -> Field:
        """`field` (two spaces) under a `register`, `enum` (four spaces) under a `field`. Returns the current field."""
        if tokens[0] == "enum":
            if field is None:
                raise TofParseError(line_no, "enum statement without a preceding field")
            if not (raw.startswith("    ") and not raw.startswith("     ")):
                raise TofParseError(line_no, "enum statement must be indented four spaces")
            field.enumerations.append(self._parse_enum(line_no, tokens, sources))
            return field
        if register is None:
            raise TofParseError(line_no, "field statement without a preceding register")
        if not (raw.startswith("  ") and not raw.startswith("   ")):
            raise TofParseError(line_no, "field statement must be indented two spaces")
        new_field = self._parse_field(line_no, tokens, sources)
        register.fields.append(new_field)
        return new_field

    def _parse_row(self, line_no, tokens, sources, ip, soc, binds, findings):
        del ip, soc, binds, findings
        spec = _rows.SPEC_BY_KEYWORD[tokens[0]]
        if spec.fail_only and self._fail is None:
            raise TofParseError(line_no, f"{spec.keyword} statement is only valid in a fail document")
        values = _read_row(line_no, tokens[1:], spec.fields, spec.keyword)
        self._open = _PendingRow(self, spec, line_no, values, sources)

    def _attach_child(self, line_no: int, raw: str, keyword: str, tokens: list[str], sources) -> None:
        if self._open is None or not self._open.accepts(keyword):
            raise TofParseError(line_no, f"{keyword} row must follow a {_CHILD_PARENTS[keyword]} statement")
        indent = len(raw) - len(raw.lstrip(" "))
        if indent != 2 or raw[indent] == "\t":
            raise TofParseError(line_no, f"{keyword} row must be indented two spaces under its {self._open.keyword}")
        self._open.add(line_no, tokens, sources)

    def _close_open(self) -> None:
        if self._open is not None:
            parent, self._open = self._open, None
            parent.close()

    def _accept_row(self, spec: _rows.RowSpec, model, line_no: int) -> None:
        ident = getattr(model, _rows.id_attr(spec))
        self._declare_id(line_no, spec.keyword, ident)
        self._rows[spec.doc_attr].append(model)
        self._row_index[ident] = (line_no, model)
        for f in spec.fields:
            value = getattr(model, f.attr)
            if f.ref is not None and value is not None:
                self._refer(line_no, f"{spec.keyword} {ident} {f.kw}", value, f.ref)

    def _check_rows(self) -> None:
        """Rules that span rows: hops share their parent's run and never run forward in time; memory writers
        belong to their read's run, precede its accept, and only ambiguous lanes may list several writers."""
        for driver in self._rows["drivers"]:
            self._check_hop(driver)
        self._check_hop_cycles()
        self._check_run_windows()
        for noload in self._rows["noloads"]:
            self._check_same_run(noload.noload_id, "noload", "site", noload.site, noload.run)
        lanes: dict[tuple[str, int], list] = {}
        for write in self._rows["memwrites"]:
            self._check_writer(write)
            lanes.setdefault((write.read, write.lane), []).append(write)
        for (read, lane), writers in lanes.items():
            if len(writers) > 1 and any(w.state != "ambiguous" for w in writers):
                offender = next((w for w in writers[1:] if w.state != "ambiguous"), writers[1])
                line_no = self._row_index[offender.memwrite_id][0]
                raise TofParseError(
                    line_no,
                    f"memwrite repeats lane {lane} of read {read}; only ambiguous lanes may list several writers",
                )

    def _check_same_run(self, ident: str, keyword: str, label: str, other: str, run: str) -> None:
        target = self._row_index.get(other)
        other_run = getattr(target[1], "run", None) if target else None
        if other_run is not None and other_run != run:
            line_no = self._row_index[ident][0]
            raise TofParseError(
                line_no, f"{keyword} {ident} run '{run}' differs from its {label} {other} run '{other_run}'"
            )

    def _check_hop(self, driver: DriverFact) -> None:
        if driver.parent is None:
            return
        target = self._row_index.get(driver.parent)
        if target is None or not isinstance(target[1], DriverFact | TraceFact):
            return
        parent = target[1]
        self._check_same_run(driver.driver_id, "driver", "parent", driver.parent, driver.run)
        if phase_key(driver.tick, driver.phase) > phase_key(parent.tick, parent.phase):
            raise TofParseError(
                self._row_index[driver.driver_id][0],
                f"driver {driver.driver_id} sample ({driver.phase} {driver.tick}) is later than its parent "
                f"{driver.parent} ({parent.phase} {parent.tick})",
            )

    def _check_hop_cycles(self) -> None:
        """A hop chain is a path back to its root (a trace, a divergence, or evidence); it never loops."""
        parents = {d.driver_id: d.parent for d in self._rows["drivers"]}
        for start, parent in parents.items():
            seen = [start]
            cur = parent
            while cur in parents and cur not in seen:
                seen.append(cur)
                cur = parents[cur]
            if cur == start:
                raise TofParseError(
                    self._row_index[start][0], f"driver parent chain loops: {' -> '.join([*seen, start])}"
                )

    def _check_run_windows(self) -> None:
        """Ticks and spans of a run-scoped row lie inside its run's declared `window`, when the run declares one."""
        for spec, fields in _RUN_SCOPED:
            for row in self._rows[spec.doc_attr]:
                for name, run_field in fields:
                    self._check_in_window(spec, row, name, getattr(row, run_field))

    def _check_in_window(self, spec: _rows.RowSpec, row, name: str, run_id: str) -> None:
        value = getattr(row, name)
        target = self._row_index.get(run_id)
        window = getattr(target[1], "window", None) if target else None
        if value is None or window is None:
            return
        lo, hi = value if isinstance(value, tuple) else (value, value)
        if lo < window[0] or hi > window[1]:
            ident = getattr(row, _rows.id_attr(spec))
            shown = f"{lo}-{hi}" if isinstance(value, tuple) else str(lo)
            raise TofParseError(
                self._row_index[ident][0],
                f"{spec.keyword} {ident} {name} {shown} lies outside run {run_id} window {window[0]}-{window[1]}",
            )

    def _check_writer(self, write: MemWriteFact) -> None:
        self._check_same_run(write.memwrite_id, "memwrite", "read", write.read, write.run)
        target = self._row_index.get(write.read)
        if target is None or write.edge_tick is None:
            return
        if write.edge_tick > target[1].accept:
            raise TofParseError(
                self._row_index[write.memwrite_id][0],
                f"memwrite {write.memwrite_id} edge_tick {write.edge_tick} is after its read {write.read} "
                f"accept {target[1].accept}",
            )

    def _parse_header(
        self,
    ) -> tuple[int, str, str | None, str | None, str | None, str | None, str | None, str | None, int]:
        idx = 0
        while idx < len(self._lines) and (not self._lines[idx].strip() or self._lines[idx].lstrip().startswith("#")):
            idx += 1
        if idx >= len(self._lines):
            raise TofParseError(1, "empty document (missing 'tapeout <version>' header)")

        line_no = idx + 1
        toks = _Tokens(line_no, self._lines[idx].strip())
        toks.expect("tapeout")
        version = _parse_int(line_no, toks.next())
        if version != TOF_VERSION:
            raise TofParseError(line_no, f"unsupported format version {version}")
        idx += 1

        while idx < len(self._lines) and (not self._lines[idx].strip() or self._lines[idx].lstrip().startswith("#")):
            idx += 1
        if idx >= len(self._lines):
            raise TofParseError(line_no, "missing subject line (ip/soc/fail) after header")

        subj_line_no = idx + 1
        subj = _Tokens(subj_line_no, self._lines[idx].strip())
        kind = subj.next()
        subject_name: str | None = None
        revision: str | None = None
        top: str | None = None
        seed: str | None = None
        stage: str | None = None
        tool: str | None = None
        if kind == "ip":
            subject_name = _unquote(subj.next())
            while subj.peek() is not None:
                attr = subj.next()
                if attr == "revision":
                    revision = _unquote(subj.next())
                elif attr == "top":
                    top = _unquote(subj.next())
                else:
                    raise TofParseError(subj_line_no, f"unexpected ip attribute '{attr}'")
        elif kind == "soc":
            if subj.peek() is not None:
                subject_name = _unquote(subj.next())
        elif kind == "fail":
            subject_name = _unquote(subj.next())
            while subj.peek() is not None:
                attr = subj.next()
                if attr == "revision":
                    revision = _unquote(subj.next())
                elif attr == "seed":
                    seed = _unquote(subj.next())
                elif attr == "stage":
                    stage = _unquote(subj.next())
                    if stage not in _FAIL_STAGE:
                        raise TofParseError(subj_line_no, f"unknown fail stage '{stage}'")
                elif attr == "tool":
                    tool = _unquote(subj.next())
                else:
                    raise TofParseError(subj_line_no, f"unexpected fail attribute '{attr}'")
        else:
            raise TofParseError(subj_line_no, f"expected 'ip', 'soc', or 'fail', got '{kind}'")
        idx += 1
        return version, kind, subject_name, revision, top, seed, stage, tool, idx

    def _dispatch(self, keyword: str):
        return {
            "module": self._parse_module,
            "bus": self._parse_bus,
            "port": self._parse_port,
            "register": self._parse_register,
            "interrupt": self._parse_interrupt,
            "clock": self._parse_clock,
            "reset": self._parse_reset,
            "param": self._parse_param,
            "instance": self._parse_instance,
            "connection": self._parse_connection,
            "define": self._parse_define,
            "assertion": self._parse_assertion,
            "irqmap": self._parse_irqmap,
            "region": self._parse_region,
            "vplan": self._parse_vplan,
            "protocol": self._parse_protocol,
            "signal": self._parse_signal,
            "block": self._parse_block,
            "fileset": self._parse_fileset,
            "file": self._parse_file,
            "clockdom": self._parse_clockdom,
            "timing": self._parse_timing,
            "mode": self._parse_mode,
            "access": self._parse_access,
            "alias": self._parse_alias,
            "ext": self._parse_ext,
            "event": self._parse_event,
            "wave": self._parse_wave,
            "ticket": self._parse_ticket,
            "cluster": self._parse_cluster,
            "bind": self._parse_bind,
            "finding": self._parse_finding,
            "claim": self._parse_claim,
            "evidence": self._parse_evidence,
            "coverage": self._parse_coverage,
            "regview": self._parse_regview,
            "omitted": self._parse_omitted,
            **dict.fromkeys(_rows.SPEC_BY_KEYWORD, self._parse_row),
        }.get(keyword)

    def _prov(self, sources: list[Provenance]) -> Provenance:
        return sources[0] if sources else Provenance(artifact="", line=None, extractor=TOF_EXTRACTOR)

    def _parse_module(self, line_no, tokens, sources, ip, soc, binds, findings):
        return None

    def _parse_bus(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("bus")
        name = _unquote(t.next())
        t.expect("protocol")
        protocol = _unquote(t.next())
        direction = BusDirection(t.next())
        base = None
        size = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "base":
                base = _parse_hex(line_no, t.next())
            elif attr == "size":
                size = _parse_hex(line_no, t.next())
            else:
                raise TofParseError(line_no, f"unexpected bus attribute '{attr}'")
        if ip is None:
            raise TofParseError(line_no, "bus statement is only valid in an ip document")
        ip.bus_interfaces.append(
            BusInterface(
                name=name, protocol=protocol, direction=direction, base=base, size=size, source=self._prov(sources)
            )
        )

    def _parse_port(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("port")
        name = _unquote(t.next())
        direction = PortDirection(t.next())
        width = 1
        width_unresolved = False
        bus = None
        role = None
        interface_type = None
        modport = None
        while t.peek() is not None:
            tok = t.next()
            if tok.startswith("[") and tok.endswith("]") and ":" in tok:
                lsb, w = _parse_bitrange(line_no, tok)
                width = lsb + w
            elif tok == "unresolved":
                width_unresolved = True
            elif tok == "bus":
                bus = _unquote(t.next())
            elif tok == "role":
                role = _unquote(t.next())
            elif tok == "interface":
                iface = _unquote(t.next())
                if "." in iface:
                    interface_type, modport = iface.split(".", 1)
                else:
                    interface_type, modport = iface, None
            else:
                raise TofParseError(line_no, f"unexpected port attribute '{tok}'")
        port = Port(
            name=name,
            direction=direction,
            width=width,
            width_unresolved=width_unresolved,
            bus=bus,
            role=role,
            interface_type=interface_type,
            modport=modport,
            source=self._prov(sources),
        )
        (ip.ports if ip is not None else soc.wrapper_ports).append(port)

    def _parse_register(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("register")
        name = _unquote(t.next())
        offset = None
        width = 32
        block_path = None
        owner = None
        count = None
        stride = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "offset":
                offset = _parse_hex(line_no, t.next())
            elif attr == "width":
                width = _parse_int(line_no, t.next())
            elif attr == "reset":
                _parse_hex(line_no, t.next())
            elif attr == "count":
                count = _parse_int(line_no, t.next())
            elif attr == "stride":
                stride = _parse_int(line_no, t.next())
            elif attr == "block":
                block_path = _unquote(t.next())
            elif attr == "owner":
                owner = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected register attribute '{attr}'")
        if offset is None:
            raise TofParseError(line_no, "register missing required 'offset'")
        reg = Register(
            name=name,
            offset=offset,
            width=width,
            block_path=block_path,
            owner=owner,
            count=count,
            stride=stride,
            source=self._prov(sources),
        )
        (ip.registers if ip is not None else soc.registers).append(reg)
        return reg

    def _parse_field(self, line_no, tokens, sources) -> Field:
        t = _Tokens(line_no, tokens=tokens)
        t.expect("field")
        name = _unquote(t.next())
        lsb, width = _parse_bitrange(line_no, t.next())
        reset = None
        sw = AccessType.RW
        hw = AccessType.NA
        alias_of = None
        broadcast_to = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "reset":
                reset = _parse_hex(line_no, t.next())
            elif attr == "sw":
                sw = _enum(line_no, t.next(), AccessType, "access")
            elif attr == "hw":
                hw = _enum(line_no, t.next(), AccessType, "access")
            elif attr == "alias_of":
                alias_of = _unquote(t.next())
            elif attr == "broadcast_to":
                broadcast_to = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected field attribute '{attr}'")
        return Field(
            name=name,
            lsb=lsb,
            width=width,
            reset=reset,
            sw_access=sw,
            hw_access=hw,
            alias_of=alias_of,
            broadcast_to=broadcast_to,
            source=self._prov(sources),
        )

    def _parse_enum(self, line_no, tokens, sources) -> Enumeration:
        t = _Tokens(line_no, tokens=tokens)
        t.expect("enum")
        name = _unquote(t.next())
        value = _parse_hex(line_no, t.next())
        description = None
        usage = None
        while t.peek() is not None:
            tok = t.next()
            if _is_quoted(tok) and description is None:
                description = _unquote(tok)
            elif tok == "usage":
                usage = _enum(line_no, t.next(), EnumUsage, "enum usage")
            else:
                raise TofParseError(line_no, f"unexpected enum attribute '{_unquote(tok)}'")
        return Enumeration(
            name=name,
            value=value,
            description=description,
            usage=usage,
            source=self._prov(sources) if sources else None,
        )

    def _parse_interrupt(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("interrupt")
        name = _unquote(t.next())
        width = 1
        dest = None
        irq = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "width":
                width = _parse_int(line_no, t.next())
            elif attr == "dest":
                dest = _unquote(t.next())
            elif attr == "irq":
                irq = _parse_int(line_no, t.next())
            else:
                raise TofParseError(line_no, f"unexpected interrupt attribute '{attr}'")
        irq_obj = Interrupt(name=name, width=width, destination=dest, cpu_irq=irq, source=self._prov(sources))
        if ip is None:
            raise TofParseError(line_no, "interrupt statement is only valid in an ip document")
        ip.interrupts.append(irq_obj)

    def _parse_clock(self, line_no, tokens, sources, ip, soc, binds, findings):
        if len(tokens) < 2:
            raise TofParseError(line_no, "clock statement missing name")
        if len(tokens) > 2:
            raise TofParseError(line_no, f"unexpected trailing tokens after clock name: {tokens[2:]}")
        name = _unquote(tokens[1])
        if ip is None:
            raise TofParseError(line_no, "clock statement is only valid in an ip document")
        ip.clocks.append(Clock(name=name, source=self._prov(sources)))

    def _parse_reset(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("reset")
        name = _unquote(t.next())
        t.expect("polarity")
        polarity = ResetPolarity(t.next())
        reset = Reset(name=name, polarity=polarity, source=self._prov(sources))
        if ip is not None:
            ip.resets.append(reset)
        else:
            soc.wrapper_resets.append(reset)

    def _parse_param(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("param")
        name = _unquote(t.next())
        value: str | int | float | None = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "value":
                value = _scalar_from_token(t.next())
            else:
                raise TofParseError(line_no, f"unexpected param attribute '{attr}'")
        if ip is None:
            raise TofParseError(line_no, "param statement is only valid in an ip document")
        ip.parameters.append(Parameter(name=name, value=value, source=self._prov(sources)))

    def _parse_instance(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("instance")
        inst_name = _unquote(t.next())
        t.expect("of")
        module_name = _unquote(t.next())
        overrides: dict[str, str] = {}
        style = ConnectionStyle.NAMED
        while t.peek() is not None:
            attr = t.next()
            if attr == "override":
                key = _unquote(t.next())
                val_scalar = _scalar_from_token(t.next())
                overrides[key] = str(val_scalar)
            elif attr == "style":
                try:
                    style = ConnectionStyle(t.next())
                except ValueError as exc:
                    raise TofParseError(line_no, "unknown connection style") from exc
            else:
                raise TofParseError(line_no, f"unexpected instance attribute '{attr}'")
        if ip is not None:
            ip.instances.append(
                IpInstance(
                    module_name=module_name,
                    instance_name=inst_name,
                    parameter_overrides=overrides,
                    source=self._prov(sources),
                )
            )
        elif soc is not None:
            soc.instantiations.append(
                ModuleInstantiation(
                    module_name=module_name,
                    instance_name=inst_name,
                    connection_style=style,
                    source=self._prov(sources),
                )
            )

    def _parse_connection(self, line_no, tokens, sources, ip, soc, binds, findings):
        if len(tokens) < 2:
            raise TofParseError(line_no, "connection statement is incomplete")
        head = _unquote(tokens[1])
        if "." not in head:
            raise TofParseError(line_no, "connection requires <instance>.<port>")
        inst_name, port_name = head.split(".", 1)
        arrow_idx = tokens.index("->") if "->" in tokens else -1
        if arrow_idx == -1 or arrow_idx + 1 >= len(tokens):
            raise TofParseError(line_no, "connection missing '-> <net>'")
        net = _unquote(tokens[arrow_idx + 1])
        if ip is not None:
            raise TofParseError(line_no, "connection statement is only valid in a soc document")
        for inst in soc.instantiations:
            if inst.instance_name == inst_name:
                inst.connections.append(PortConnection(port_name=port_name, net_expr=net))
                return
        inst = ModuleInstantiation(
            module_name="",
            instance_name=inst_name,
            connections=[PortConnection(port_name=port_name, net_expr=net)],
            connection_style=ConnectionStyle.NAMED,
            source=self._prov(sources),
        )
        soc.instantiations.append(inst)
        return

    def _parse_define(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("define")
        name = _unquote(t.next())
        t.expect("value")
        scalar = _scalar_from_token(t.next())
        value: int | str = scalar if isinstance(scalar, (int, str)) else str(scalar)
        if soc is not None:
            soc.firmware_defines.append(FirmwareDefine(name=name, value=value, source=self._prov(sources)))

    def _parse_assertion(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("assertion")
        name = _unquote(t.next())
        signals: list[str] = []
        expects: dict[str, int | str] = {}
        while t.peek() is not None:
            attr = t.next()
            if attr == "signals":
                signals = [s for s in _unquote(t.next()).split(",") if s]
            elif attr == "expects":
                for pair in _unquote(t.next()).split(","):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        expects[k] = int(v, 0) if _looks_int(v) else v
            else:
                raise TofParseError(line_no, f"unexpected assertion attribute '{attr}'")
        if soc is not None:
            soc.assertions.append(
                AssertionRef(
                    name=name,
                    referenced_signals=signals,
                    expected_values=expects,
                    source=self._prov(sources),
                )
            )

    def _parse_irqmap(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("irqmap")
        signal = _unquote(t.next())
        t.expect("irq")
        irq = _parse_int(line_no, t.next())
        if soc is not None:
            soc.interrupt_map.append(InterruptMapping(signal=signal, cpu_irq=irq, source=self._prov(sources)))

    def _parse_region(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("region")
        name = _unquote(t.next())
        base = None
        size = None
        owner = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "base":
                base = _parse_hex(line_no, t.next())
            elif attr == "size":
                size = _parse_hex(line_no, t.next())
            elif attr == "owner":
                owner = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected region attribute '{attr}'")
        if base is None or size is None:
            raise TofParseError(line_no, "region requires 'base' and 'size'")
        if soc is not None:
            soc.address_regions.append(
                AddressRegion(name=name, base=base, size=size, owner=owner, source=self._prov(sources))
            )

    def _parse_vplan(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("vplan")
        item_id = _unquote(t.next())
        description = _unquote(t.next())
        signals: list[str] = []
        registers: list[str] = []
        while t.peek() is not None:
            attr = t.next()
            if attr == "signals":
                signals = [s for s in _unquote(t.next()).split(",") if s]
            elif attr == "registers":
                registers = [s for s in _unquote(t.next()).split(",") if s]
            else:
                raise TofParseError(line_no, f"unexpected vplan attribute '{attr}'")
        if soc is not None:
            soc.verification_plan_items.append(
                VerificationPlanItem(
                    item_id=item_id,
                    description=description,
                    referenced_signals=signals,
                    referenced_registers=registers,
                    source=self._prov(sources),
                )
            )

    def _parse_protocol(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("protocol")
        name = _unquote(t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected protocol attribute '{t.peek()}'")
        _host(ip, soc).protocols.append(Protocol(name=name, source=self._prov(sources)))

    def _parse_signal(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("signal")
        name = _unquote(t.next())
        t.expect("protocol")
        protocol = _unquote(t.next())
        on_roles: list[ProtocolSignalOn] = []
        width = None
        presence = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "on":
                bus_dir = _enum(line_no, t.next(), BusDirection, "bus direction")
                port_dir = _enum(line_no, t.next(), PortDirection, "port direction")
                on_roles.append(ProtocolSignalOn(bus_direction=bus_dir, direction=port_dir))
            elif attr == "width":
                width = _parse_int(line_no, t.next())
            elif attr == "required":
                presence = SignalPresence.REQUIRED
            elif attr == "optional":
                presence = SignalPresence.OPTIONAL
            else:
                raise TofParseError(line_no, f"unexpected signal attribute '{attr}'")
        _host(ip, soc).protocol_signals.append(
            ProtocolSignal(
                name=name,
                protocol=protocol,
                on=on_roles,
                width=width,
                presence=presence,
                source=self._prov(sources),
            )
        )

    def _parse_block(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("block")
        name = _unquote(t.next())
        base = None
        size = None
        width = None
        region = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "base":
                base = _parse_hex(line_no, t.next())
            elif attr == "size":
                size = _parse_hex(line_no, t.next())
            elif attr == "width":
                width = _parse_int(line_no, t.next())
            elif attr == "region":
                region = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected block attribute '{attr}'")
        _host(ip, soc).blocks.append(
            RegisterBlock(name=name, base=base, size=size, width=width, region=region, source=self._prov(sources))
        )

    def _parse_fileset(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("fileset")
        name = _unquote(t.next())
        view = None
        language = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "view":
                view = _unquote(t.next())
            elif attr == "language":
                language = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected fileset attribute '{attr}'")
        _host(ip, soc, self._fail).filesets.append(
            FileSet(name=name, view=view, language=language, source=self._prov(sources))
        )

    def _parse_file(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("file")
        path = _unquote(t.next())
        t.expect("fileset")
        fileset = _unquote(t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected file attribute '{t.peek()}'")
        _host(ip, soc, self._fail).files.append(FileRef(path=path, fileset=fileset, source=self._prov(sources)))

    def _parse_clockdom(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("clockdom")
        name = _unquote(t.next())
        t.expect("signals")
        signals = [s for s in _unquote(t.next()).split(",") if s]
        if not signals:
            raise TofParseError(line_no, "clockdom requires at least one signal")
        module = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "module":
                module = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected clockdom attribute '{attr}'")
        _host(ip, soc).clock_domains.append(
            ClockDomain(name=name, signals=signals, module=module, source=self._prov(sources))
        )

    def _parse_timing(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("timing")
        t.expect("port")
        port = _unquote(t.next())
        t.expect("clock")
        clock = _unquote(t.next())
        t.expect("delay")
        delay = _parse_int(line_no, t.next())
        if not 0 <= delay <= 100:
            raise TofParseError(line_no, "timing delay must be 0-100 percent of clock cycle")
        edge = None
        kind = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "edge":
                edge = _enum(line_no, t.next(), TimingEdge, "timing edge")
            elif attr == "kind":
                kind = _enum(line_no, t.next(), TimingKind, "timing kind")
            else:
                raise TofParseError(line_no, f"unexpected timing attribute '{attr}'")
        _host(ip, soc).timings.append(
            PortTiming(port=port, clock=clock, delay=delay, edge=edge, kind=kind, source=self._prov(sources))
        )

    def _parse_mode(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("mode")
        name = _unquote(t.next())
        when_field = None
        when_value = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "when":
                if when_field is not None:
                    raise TofParseError(line_no, "mode may have only one when equality")
                when_field = _parse_field_ref(line_no, t.next())
                eq = t.next()
                if eq != "=":
                    raise TofParseError(
                        line_no,
                        f"mode when must be a single equality field:NAME = 0xNN, got '{_unquote(eq)}'",
                    )
                when_value = _parse_hex(line_no, t.next())
            else:
                raise TofParseError(line_no, f"unexpected mode attribute '{attr}'")
        _host(ip, soc).modes.append(
            Mode(name=name, when_field=when_field, when_value=when_value, source=self._prov(sources))
        )

    def _parse_access(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("access")
        field = _parse_field_ref(line_no, t.next())
        t.expect("sw")
        sw = _enum(line_no, t.next(), AccessType, "access")
        mode = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "mode":
                if mode is not None:
                    raise TofParseError(line_no, "access may have only one mode")
                mode = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected access attribute '{attr}'")
        _host(ip, soc).field_accesses.append(FieldAccess(field=field, sw=sw, mode=mode, source=self._prov(sources)))

    def _parse_alias(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("alias")
        src_name = _parse_field_ref(line_no, t.next())
        t.expect("of")
        tgt_name = _parse_field_ref(line_no, t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected alias attribute '{t.peek()}'")
        binds.append(
            Bind(
                source=NodeRef(kind=NodeKind.FIELD, name=src_name),
                target=NodeRef(kind=NodeKind.FIELD, name=tgt_name),
                trust=BindTrust.CONFIRMED,
                provenance=sources[0] if sources else None,
            )
        )
        self._pending_aliases.append((src_name, tgt_name))

    def _parse_ext(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("ext")
        t.expect("vendor")
        vendor = _unquote(t.next())
        t.expect("key")
        key = _unquote(t.next())
        t.expect("value")
        value = _scalar_from_token(t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected ext attribute '{t.peek()}'")
        _host(ip, soc, self._fail).extensions.append(
            TypedExtension(vendor=vendor, key=key, value=value, source=self._prov(sources))
        )

    def _apply_pending_aliases(self, ip: IpSnapshot | None, soc: SocSnapshot | None) -> None:
        registers: list[Register] = []
        if ip is not None:
            registers.extend(ip.registers)
        if soc is not None:
            registers.extend(soc.registers)
        for field_name, of_name in self._pending_aliases:
            field = _lookup_field(registers, field_name)
            if field is not None:
                field.alias_of = of_name

    def _require_fail(self, line_no: int, keyword: str) -> FailSnapshot:
        if self._fail is None:
            raise TofParseError(line_no, f"{keyword} statement is only valid in a fail document")
        return self._fail

    def _parse_event(self, line_no, tokens, sources, ip, soc, binds, findings):
        fail = self._require_fail(line_no, "event")
        t = _Tokens(line_no, tokens=tokens)
        t.expect("event")
        severity = _unquote(t.next())
        if severity not in _EVENT_SEVERITY:
            raise TofParseError(line_no, f"unknown event severity '{severity}'")
        time = component = tag = expected = actual = message = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "time":
                time = _parse_int(line_no, t.next())
            elif attr == "component":
                component = _unquote(t.next())
            elif attr == "tag":
                tag = _unquote(t.next())
            elif attr == "expected":
                expected = _unquote(t.next())
            elif attr == "actual":
                actual = _unquote(t.next())
            elif attr == "message":
                message = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected event attribute '{attr}'")
        if not sources or sources[0].line is None:
            raise TofParseError(line_no, "event cite requires path:line")
        fail.events.append(
            Event(
                severity=severity,
                time=time,
                component=component,
                tag=tag,
                expected=expected,
                actual=actual,
                message=message,
                source=self._prov(sources),
            )
        )

    def _parse_wave(self, line_no, tokens, sources, ip, soc, binds, findings):
        fail = self._require_fail(line_no, "wave")
        t = _Tokens(line_no, tokens=tokens)
        t.expect("wave")
        signal = _unquote(t.next())
        t.expect("time")
        time = _parse_int(line_no, t.next())
        t.expect("value")
        value = _unquote(t.next())
        run = phase = None
        if t.peek() == "run":
            t.next()
            run = _ref_id(line_no, t.next(), "run")
            self._refer(line_no, f"wave {signal}", run, "run")
        if t.peek() == "phase":
            t.next()
            phase = _phase(line_no, t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected wave attribute '{t.peek()}'")
        fail.waves.append(
            WaveSample(signal=signal, time=time, value=value, run=run, phase=phase, source=self._prov(sources))
        )

    def _parse_ticket(self, line_no, tokens, sources, ip, soc, binds, findings):
        fail = self._require_fail(line_no, "ticket")
        t = _Tokens(line_no, tokens=tokens)
        t.expect("ticket")
        t.expect("blame")
        blame = _unquote(t.next())
        if blame not in _BLAME_KIND:
            raise TofParseError(line_no, f"unknown blame '{blame}'")
        confidence = owner = cluster = summary = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "confidence":
                confidence = float(_unquote(t.next()))
            elif attr == "owner":
                owner = _unquote(t.next())
                if owner not in _TICKET_OWNER:
                    raise TofParseError(line_no, f"unknown ticket owner '{owner}'")
            elif attr == "cluster":
                cluster = _unquote(t.next())
            elif attr == "summary":
                tok = t.next()
                if not _is_quoted(tok):
                    raise TofParseError(line_no, "ticket summary must be a quoted string")
                summary = _unquote(tok)
            else:
                raise TofParseError(line_no, f"unexpected ticket attribute '{attr}'")
        for src in sources:
            if src.line is None:
                raise TofParseError(line_no, "ticket cite requires path:line")
        fail.tickets.append(
            Ticket(
                blame=blame,
                confidence=confidence,
                owner=owner,
                cluster=cluster,
                summary=summary,
                source=self._prov(sources),
            )
        )

    def _parse_cluster(self, line_no, tokens, sources, ip, soc, binds, findings):
        fail = self._require_fail(line_no, "cluster")
        t = _Tokens(line_no, tokens=tokens)
        t.expect("cluster")
        cluster_id = _unquote(t.next())
        count = signature = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "count":
                count = _parse_int(line_no, t.next())
            elif attr == "signature":
                signature = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected cluster attribute '{attr}'")
        fail.clusters.append(Cluster(id=cluster_id, count=count, signature=signature, source=self._prov(sources)))

    def _parse_bind(self, line_no, tokens, sources, ip, soc, binds, findings):
        if "->" not in tokens:
            raise TofParseError(line_no, "bind missing '->'")
        arrow = tokens.index("->")
        if arrow < 2 or arrow + 1 >= len(tokens):
            raise TofParseError(line_no, "bind requires '<src> -> <target>'")
        source_ref = self._node_ref(line_no, tokens[1])
        target_ref = self._node_ref(line_no, tokens[arrow + 1])
        relation = value = confidence = producer = valid_from = valid_until = None
        trust = BindTrust.CONFIRMED
        evidence_ids: list[str] = []
        mapping: dict = {}
        who = f"bind {source_ref} -> {target_ref}"
        t = _Tokens(line_no, tokens=tokens[arrow + 2 :])
        while t.peek() is not None:
            attr = t.next()
            if attr == "relation":
                relation = _unquote(t.next())
                if relation not in MAPPING_RELATIONS:
                    raise TofParseError(line_no, f"unknown relation '{relation}'")
            elif attr == "value":
                value = _parse_hex(line_no, t.next())
            elif attr == "confidence":
                confidence = float(_unquote(t.next()))
            elif attr in _TRUST_TIERS:
                trust = BindTrust(attr)
            elif attr == "producer":
                producer = _unquote(t.next())
            elif attr == "valid_from":
                valid_from = _unquote(t.next())
            elif attr == "valid_until":
                valid_until = _unquote(t.next())
            elif attr == "evidence":
                eid = _ref_id(line_no, t.next(), "evidence")
                evidence_ids.append(eid)
                self._refer(line_no, f"bind {source_ref} -> {target_ref}", eid)
            else:
                self._bind_mapping_attr(line_no, attr, t, who, mapping)
        bind = _build_bind(
            line_no,
            source=source_ref,
            target=target_ref,
            relation=relation,
            value=value,
            confidence=confidence,
            trust=trust,
            producer=producer,
            valid_from=valid_from,
            valid_until=valid_until,
            evidence_ids=evidence_ids,
            provenance=sources[0] if sources else None,
            **mapping,
        )
        binds.append(bind)
        self._open = _BindParent(binds[-1])

    def _bind_mapping_attr(self, line_no: int, attr: str, t: _Tokens, who: str, mapping: dict) -> None:
        """`method`, `run`, `observed`: the cross-representation mapping fields. Each may appear once."""
        if attr not in _BIND_MAPPING_ATTRS:
            raise TofParseError(line_no, f"unexpected bind attribute '{attr}'")
        if attr in mapping:
            raise TofParseError(line_no, f"bind attribute '{attr}' is repeated")
        if attr == "method":
            mapping["method"] = _literal(line_no, t.next(), MappingMethod, "mapping method")
        elif attr == "run":
            mapping["run"] = _ref_id(line_no, t.next(), "run")
            self._refer(line_no, who, mapping["run"], "run")
        else:
            mapping["observed"] = _read_row(line_no, [t.next()], (_rows.F(None, "v", _rows.SPAN),), "bind observed")[
                "v"
            ]

    def _node_ref(self, line_no: int, token: str) -> NodeRef:
        if _is_quoted(token):
            raise TofParseError(line_no, f"node ref must be a bareword kind:name, got quoted {_unquote(token)!r}")
        if ":" not in token:
            raise TofParseError(line_no, f"node ref requires kind:name, got '{token}'")
        kind_s, name = token.split(":", 1)
        try:
            kind = require_identifier(kind_s)
        except ValueError as exc:
            raise TofParseError(line_no, f"node kind must be an identifier, got '{kind_s}'") from exc
        if not name:
            raise TofParseError(line_no, f"node ref '{token}' is missing a name after ':'")
        return NodeRef(kind=kind, name=name)

    def _parse_claim(self, line_no, tokens, sources, ip, soc, binds, findings):
        del ip, soc, binds, findings
        t = _Tokens(line_no, tokens=tokens)
        t.expect("claim")
        claim_id = _ref_id(line_no, t.next(), "claim")
        t.expect("subject")
        subject = _unquote(t.next())
        t.expect("predicate")
        predicate = _unquote(t.next())
        t.expect("value")
        value = _unquote(t.next())
        t.expect("validity")
        validity = _unquote(t.next())
        if validity not in _VALIDITY:
            raise TofParseError(line_no, f"unknown validity '{validity}'")
        ownership = scope = revision = producer = None
        evidence_ids: list[str] = []
        while t.peek() is not None:
            attr = t.next()
            if attr == "ownership":
                ownership = _unquote(t.next())
            elif attr == "scope":
                scope = _unquote(t.next())
            elif attr == "revision":
                revision = _unquote(t.next())
            elif attr == "producer":
                producer = _unquote(t.next())
            elif attr == "evidence":
                eid = _ref_id(line_no, t.next(), "evidence")
                evidence_ids.append(eid)
                self._refer(line_no, f"claim {claim_id}", eid)
            else:
                raise TofParseError(line_no, f"unexpected claim attribute '{attr}'")
        if validity in {"supported", "refuted"} and not evidence_ids:
            raise TofParseError(line_no, "validity supported/refuted requires evidence")
        prior = self._claim_ids.get(claim_id)
        if prior is not None:
            raise TofParseError(line_no, f"duplicate claim id '{claim_id}' (first declared on line {prior})")
        self._claim_ids[claim_id] = line_no
        self._claims.append(
            ClaimFact(
                claim_id=claim_id,
                subject=subject,
                predicate=predicate,
                value=value,
                validity=validity,
                evidence_ids=evidence_ids,
                ownership=ownership,
                scope=scope,
                revision=revision,
                producer=producer,
                source=sources[0] if sources else None,
            )
        )

    def _parse_evidence(self, line_no, tokens, sources, ip, soc, binds, findings):
        del sources, ip, soc, binds, findings
        t = _Tokens(line_no, tokens=tokens)
        t.expect("evidence")
        evidence_id = _ref_id(line_no, t.next(), "evidence")
        t.expect("provenance")
        provenance = _unquote(t.next())
        if provenance not in _PROVENANCE:
            raise TofParseError(line_no, f"unknown provenance '{provenance}'")
        t.expect("cite")
        cite, wave_signal, wave_time, wave_time_hi, wave_phase = _parse_cite(line_no, t)
        run = None
        parent = None
        note = ""
        while t.peek() is not None:
            attr = t.next()
            if attr == "parent":
                if parent is not None:
                    raise TofParseError(line_no, "evidence may name only one parent")
                parent = _ref_id(line_no, t.next(), "parent")
                if parent == evidence_id:
                    raise TofParseError(line_no, f"evidence '{evidence_id}' cannot be its own parent")
                self._refer(line_no, f"evidence {evidence_id} parent", parent)
            elif attr == "note":
                note = _unquote(t.next())
            elif attr == "run":
                if run is not None:
                    raise TofParseError(line_no, "evidence attribute 'run' is repeated")
                run = _ref_id(line_no, t.next(), "run")
                self._refer(line_no, f"evidence {evidence_id}", run, "run")
            else:
                raise TofParseError(line_no, f"unexpected evidence attribute '{attr}'")
        self._declare_id(line_no, "evidence", evidence_id)
        try:
            fact = EvidenceFact(
                evidence_id=evidence_id,
                provenance=provenance,
                cite=cite,
                note=note,
                wave_signal=wave_signal,
                wave_time=wave_time,
                wave_time_hi=wave_time_hi,
                wave_phase=wave_phase,
                run=run,
                parent=parent,
            )
        except ValidationError as exc:
            raise TofParseError(line_no, _validation_message(exc)) from exc
        self._evidence.append(fact)

    def _parse_coverage(self, line_no, tokens, sources, ip, soc, binds, findings):
        del ip, soc, binds, findings
        t = _Tokens(line_no, tokens=tokens)
        t.expect("coverage")
        coverage_id = _ref_id(line_no, t.next(), "coverage")
        t.expect("tool")
        tool = _unquote(t.next())
        version = testbench = seed = revision = None
        while t.peek() in {"version", "testbench", "seed", "revision"}:
            attr = t.next()
            if attr == "version":
                version = _unquote(t.next())
            elif attr == "testbench":
                testbench = _unquote(t.next())
            elif attr == "seed":
                seed = _unquote(t.next())
            else:
                revision = _unquote(t.next())
        t.expect("file")
        file = _unquote(t.next())
        metrics: list[CoverageMetric] = []
        artifacts: list[ArtifactDigest] = []
        while t.peek() is not None:
            attr = t.next()
            if attr == "artifact":
                path = _unquote(t.next())
                t.expect("sha256")
                digest = _unquote(t.next())
                try:
                    artifacts.append(ArtifactDigest(path=path, sha256=digest))
                except ValueError as exc:
                    raise TofParseError(line_no, f"artifact sha256 must be 64 hex digits, got '{digest}'") from exc
            else:
                try:
                    kind = require_identifier(_unquote(attr))
                except ValueError as exc:
                    raise TofParseError(line_no, f"unexpected coverage attribute '{_unquote(attr)}'") from exc
                if any(m.kind == kind for m in metrics):
                    raise TofParseError(line_no, f"duplicate coverage metric '{kind}'")
                hit, total = _parse_metric(line_no, t.next())
                metrics.append(CoverageMetric(kind=kind, hit=hit, total=total))
        if not sources or sources[0].line is None:
            raise TofParseError(line_no, "coverage cite requires path:line")
        self._declare_id(line_no, "coverage", coverage_id)
        self._coverage.append(
            CoverageFact(
                coverage_id=coverage_id,
                tool=tool,
                version=version,
                testbench=testbench,
                seed=seed,
                revision=revision,
                file=file,
                metrics=metrics,
                artifacts=artifacts,
                source=self._prov(sources),
            )
        )

    def _parse_regview(self, line_no, tokens, sources, ip, soc, binds, findings):
        del ip, soc, binds, findings
        t = _Tokens(line_no, tokens=tokens)
        t.expect("regview")
        regview_id = _ref_id(line_no, t.next(), "regview")
        t.expect("view")
        view_s = _unquote(t.next())
        try:
            view = require_identifier(view_s)
        except ValueError as exc:
            raise TofParseError(line_no, f"regview view must be an identifier, got '{view_s}'") from exc
        golden = False
        if t.peek() == "golden":
            t.next()
            golden = True
        t.expect("register")
        register = _unquote(t.next())
        field = None
        if t.peek() == "field":
            t.next()
            field = _unquote(t.next())
        t.expect("offset")
        offset = _parse_hex(line_no, t.next())
        bit = None
        access = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "bit":
                bit = _parse_int(line_no, t.next())
            elif attr == "access":
                access = _enum(line_no, t.next(), RegisterAccess, "register access")
            else:
                raise TofParseError(line_no, f"unexpected regview attribute '{attr}'")
        if not sources:
            raise TofParseError(line_no, "regview requires at least one @ path:line cite")
        for src in sources:
            if src.line is None:
                raise TofParseError(line_no, "regview cite requires path:line")
        self._declare_id(line_no, "regview", regview_id)
        self._regviews.append(
            RegisterViewFact(
                regview_id=regview_id,
                view=view,
                golden=golden,
                register_ref=register,
                field_ref=field,
                offset=offset,
                bit=bit,
                access=access,
                sources=sources,
            )
        )

    def _parse_omitted(self, line_no, tokens, sources, ip, soc, binds, findings):
        del sources, ip, soc, binds, findings
        t = _Tokens(line_no, tokens=tokens)
        t.expect("omitted")
        ref = self._node_ref(line_no, t.next())
        t.expect("reason")
        reason = _unquote(t.next())
        classification = None
        if t.peek() == "classification":
            t.next()
            classification = _unquote(t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected omitted attribute '{t.peek()}'")
        self._omitted_refs.add((ref.kind, ref.name))
        self._omitted.append(OmittedFact(ref=ref, reason=reason, classification=classification))

    def _parse_finding(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, tokens=tokens)
        t.expect("finding")
        rule_id = _unquote(t.next())
        severity = _enum(line_no, _unquote(t.next()), FindingSeverity, "finding severity")
        title_tok = t.next()
        if not _is_quoted(title_tok):
            raise TofParseError(line_no, "finding title must be a quoted string")
        title = _unquote(title_tok)
        before = after = None
        register_ref = field_ref = port_ref = reset_ref = candidate_reset_ref = None
        register_offset = register_offset_after = None
        confidence = None
        reason_codes: list[str] = []
        description: str | None = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "before":
                before = _unquote(t.next())
            elif attr == "after":
                after = _unquote(t.next())
            elif attr == "register":
                register_ref = _unquote(t.next())
            elif attr == "field":
                field_ref = _unquote(t.next())
            elif attr == "port":
                port_ref = _unquote(t.next())
            elif attr == "reset_sig":
                reset_ref = _unquote(t.next())
            elif attr == "candidate_reset_sig":
                candidate_reset_ref = _unquote(t.next())
            elif attr == "offset":
                register_offset = _parse_hex(line_no, t.next())
            elif attr == "offset_after":
                register_offset_after = _parse_hex(line_no, t.next())
            elif attr == "confidence":
                confidence = float(_unquote(t.next()))
            elif attr == "reasons":
                reason_codes = [c for c in _unquote(t.next()).split(",") if c]
            elif attr == "desc":
                description = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected finding attribute '{attr}'")
        for src in sources:
            if src.line is None:
                raise TofParseError(line_no, "finding cite requires path:line (mixed line-less fails)")
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                description=description if description is not None else title,
                before=before,
                after=after,
                register_ref=register_ref,
                field_ref=field_ref,
                port_ref=port_ref,
                reset_ref=reset_ref,
                candidate_reset_ref=candidate_reset_ref,
                register_offset=register_offset,
                register_offset_after=register_offset_after,
                confidence=confidence,
                reason_codes=reason_codes,
                sources=sources,
            )
        )


_CHILD_PARENTS = {
    **{
        c.keyword: " or ".join(s.keyword for s in _rows.ROW_SPECS if s.child(c.keyword))
        for s in _rows.ROW_SPECS
        for c in s.children
    },
    "ambiguous": "bind",
}
# Run-scoped rows: (spec, ((tick-or-span field, run field), ...)). Checked against the run's declared window.
_RUN_SCOPED = (
    (_rows.TRACE, (("tick", "run"),)),
    (_rows.DRIVER, (("tick", "run"),)),
    (_rows.NOLOAD, (("edge_tick", "run"),)),
    (_rows.XCLASS, (("tick", "run"),)),
    (_rows.MEMREAD, (("tick", "run"), ("accept", "run"))),
    (_rows.MEMWRITE, (("edge_tick", "run"),)),
    (_rows.SDFCHECK, (("ref_tick", "run"), ("data_tick", "run"))),
    (_rows.SDFARC, (("in_tick", "run"), ("out_tick", "run"))),
    (_rows.QUERY, (("window", "run"),)),
    (_rows.DIVERGE, (("a_tick", "a"), ("b_tick", "b"), ("a_bounds", "a"), ("b_bounds", "b"))),
)
_BIND_MAPPING_ATTRS = frozenset({"method", "run", "observed"})
_BIND_CANDIDATE_FIELDS = (
    _rows.F(None, "target", _rows.NODE),
    _rows.F("confidence", "confidence", _rows.PROBABILITY),
)


def _validation_message(exc: ValidationError) -> str:
    msg = exc.errors()[0]["msg"]
    return msg.removeprefix("Value error, ")


def _read_row(line_no: int, tokens: list[str], fields, stmt: str) -> dict:
    try:
        return _rows.read_fields(_Tokens(line_no, tokens=tokens), fields, stmt)
    except TofParseError:
        raise
    except ValueError as exc:
        raise TofParseError(line_no, str(exc)) from exc


def _one_cite(line_no: int, sources: list[Provenance], stmt: str) -> Provenance | None:
    if len(sources) > 1:
        raise TofParseError(line_no, f"{stmt} takes at most one @ path:line cite")
    if sources and sources[0].line is None:
        raise TofParseError(line_no, f"{stmt} cite requires path:line")
    return sources[0] if sources else None


def _build(line_no: int, model_cls, values: dict, sources: list[Provenance], stmt: str):
    try:
        return model_cls(**values, source=_one_cite(line_no, sources, stmt))
    except ValidationError as exc:
        raise TofParseError(line_no, _validation_message(exc)) from exc


class _PendingRow:
    """A parsed parent row waiting for its two-space child rows; built and validated when the next statement starts."""

    def __init__(self, parser: TofParser, spec: _rows.RowSpec, line_no: int, values: dict, sources) -> None:
        self.parser = parser
        self.spec = spec
        self.keyword = spec.keyword
        self.line_no = line_no
        self.values = values
        self.sources = sources
        self.children: dict[str, list] = {c.keyword: [] for c in spec.children}

    def accepts(self, keyword: str) -> bool:
        return keyword in self.children

    def add(self, line_no: int, tokens: list[str], sources) -> None:
        child = self.spec.child(tokens[0])
        values = _read_row(line_no, tokens[1:], child.fields, child.keyword)
        self.children[child.keyword].append(_build(line_no, child.model, values, sources, child.keyword))

    def close(self) -> None:
        values = dict(self.values)
        for child in self.spec.children:
            values[child.attr] = self.children[child.keyword]
        model = _build(self.line_no, self.spec.model, values, self.sources, self.keyword)
        self.parser._accept_row(self.spec, model, self.line_no)


class _BindParent:
    """`ambiguous` child rows under a bind: targets still in contention for an unresolved mapping."""

    keyword = "bind"

    def __init__(self, bind: Bind) -> None:
        self.bind = bind

    def accepts(self, keyword: str) -> bool:
        return keyword == "ambiguous"

    def add(self, line_no: int, tokens: list[str], sources) -> None:
        if sources:
            raise TofParseError(line_no, "ambiguous row does not take an @ cite")
        values = _read_row(line_no, tokens[1:], _BIND_CANDIDATE_FIELDS, "ambiguous")
        try:
            self.bind.ambiguous.append(BindCandidate(**values))
            check_bind_candidates(self.bind)
        except ValidationError as exc:
            raise TofParseError(line_no, _validation_message(exc)) from exc
        except ValueError as exc:
            raise TofParseError(line_no, str(exc)) from exc

    def close(self) -> None:
        return None


def _soc_is_empty(soc: SocSnapshot) -> bool:
    return not (
        soc.wrapper_ports
        or soc.wrapper_resets
        or soc.instantiations
        or soc.interrupt_map
        or soc.firmware_defines
        or soc.assertions
        or soc.verification_plan_items
        or soc.address_regions
        or soc.registers
        or soc.protocols
        or soc.protocol_signals
        or soc.blocks
        or soc.filesets
        or soc.files
        or soc.clock_domains
        or soc.timings
        or soc.modes
        or soc.field_accesses
        or soc.extensions
    )


def _host(ip: IpSnapshot | None, soc: SocSnapshot | None, fail: FailSnapshot | None = None):
    if fail is not None:
        return fail
    if ip is not None:
        return ip
    return soc


def _parse_field_ref(line_no: int, token: str) -> str:
    t = _unquote(token)
    if not t.startswith("field:"):
        raise TofParseError(line_no, f"expected field:dotted.name, got '{t}'")
    name = t[len("field:") :]
    if not name:
        raise TofParseError(line_no, "field: reference is missing a name")
    return name


def _lookup_field(registers: list[Register], dotted: str) -> Field | None:
    if "." not in dotted:
        matches = [f for r in registers for f in r.fields if f.name == dotted]
        return matches[0] if len(matches) == 1 else None
    head, field_name = dotted.rsplit(".", 1)
    for reg in registers:
        if reg.qualified_name == head or reg.name == head:
            found = reg.get_field(field_name)
            if found is not None:
                return found
    return None


def _dedupe_binds(binds: list[Bind]) -> list[Bind]:
    seen: set[tuple] = set()
    out: list[Bind] = []
    for bind in binds:
        key = (
            bind.source.kind,
            bind.source.name,
            bind.target.kind,
            bind.target.name,
            bind.relation,
            bind.value,
            bind.trust,
            bind.method,
            bind.run,
            bind.observed,
            tuple(str(c.target) for c in bind.ambiguous),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(bind)
    return out


def _looks_int(raw: str) -> bool:
    try:
        int(raw, 0)
        return True
    except ValueError:
        return False


def _scalar_from_token(token: str) -> int | float | str:
    if _is_quoted(token):
        return _unquote(token)
    raw = token
    if _looks_int(raw):
        return int(raw, 0)
    try:
        if any(c in raw for c in ".eE"):
            return float(raw)
    except ValueError:
        pass
    return raw


def parse_tapeout(text: str) -> TapeoutDocument:
    return TofParser(text).parse()


def parse_file(path: str) -> TapeoutDocument:
    with open(path, "r", encoding="utf-8") as f:
        return parse_tapeout(f.read())


__all__ = ["TOF_VERSION", "TofParseError", "TofParser", "parse_file", "parse_tapeout"]
