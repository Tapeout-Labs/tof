"""Recursive-descent parser for the Tapeout Object Format (.tapeout).

Line-oriented: each non-blank, non-comment line is exactly one statement.
Permitted nesting is `field` lines indented two spaces under their `register`,
and `enum` lines indented four spaces under their `field`.
Every parse error raises TofParseError with the 1-based line number.
"""

from __future__ import annotations

from tof.models import (
    TOF_EXTRACTOR,
    TOF_VERSION,
    AccessType,
    AddressRegion,
    AssertionRef,
    Bind,
    BindTrust,
    BusDirection,
    BusInterface,
    Clock,
    ClockDomain,
    ConnectionStyle,
    Enumeration,
    EnumUsage,
    Field,
    FieldAccess,
    FileRef,
    FileSet,
    Finding,
    FindingSeverity,
    FindingStatus,
    FirmwareDefine,
    Interrupt,
    InterruptMapping,
    IpInstance,
    IpSnapshot,
    Mode,
    ModuleInstantiation,
    NodeKind,
    NodeRef,
    Parameter,
    Port,
    PortConnection,
    PortDirection,
    PortTiming,
    Protocol,
    ProtocolSignal,
    ProtocolSignalOn,
    Provenance,
    Register,
    RegisterBlock,
    Reset,
    ResetPolarity,
    SignalPresence,
    SocSnapshot,
    TapeoutDocument,
    TimingEdge,
    TimingKind,
    TypedExtension,
    VerificationPlanItem,
)

_ACCESS_BY_TOKEN = {
    "rw1c": AccessType.RW1C,
    "rw1s": AccessType.RW1S,
    "rw0c": AccessType.RW0C,
    "rw": AccessType.RW,
    "r": AccessType.RO,
    "w": AccessType.WO,
    "na": AccessType.NA,
}

_STATUS_BY_TOKEN = {
    "confirmed": FindingStatus.CONFIRMED,
    "proposed": FindingStatus.PROPOSED,
    "unknown": FindingStatus.UNKNOWN,
}

_SEVERITY_BY_TOKEN = {
    "blocking": FindingSeverity.BLOCKING,
    "warning": FindingSeverity.WARNING,
    "info": FindingSeverity.INFO,
}


class TofParseError(ValueError):
    """A .tapeout document failed to parse. Carries the offending line number."""

    def __init__(self, line_no: int, message: str) -> None:
        self.line_no = line_no
        super().__init__(f"line {line_no}: {message}")


class _Tokens:
    """Whitespace-split tokens of a single logical line, respecting double-quoted strings."""

    def __init__(self, line_no: int, raw: str) -> None:
        self.line_no = line_no
        self.raw = raw
        self.tokens = _lex(line_no, raw)
        self.pos = 0

    def peek(self) -> str | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def next(self) -> str:
        if self.pos >= len(self.tokens):
            raise TofParseError(self.line_no, "unexpected end of line")
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect(self, keyword: str) -> None:
        tok = self.next()
        if tok != keyword:
            raise TofParseError(self.line_no, f"expected '{keyword}', got '{tok}'")

    def remaining(self) -> list[str]:
        rest = self.tokens[self.pos :]
        self.pos = len(self.tokens)
        return rest


def _lex(line_no: int, raw: str) -> list[str]:
    """Split a line into tokens. Double-quoted strings are single tokens (with escapes)."""
    tokens: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if c in " \t":
            i += 1
            continue
        if c == '"':
            i += 1
            buf: list[str] = []
            while i < n:
                ch = raw[i]
                if ch == "\\" and i + 1 < n:
                    nxt = raw[i + 1]
                    buf.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, nxt))
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    break
                buf.append(ch)
                i += 1
            else:
                raise TofParseError(line_no, "unterminated quoted string")
            tokens.append("\0STR\0" + "".join(buf))
            continue
        # bareword: run until whitespace
        start = i
        while i < n and raw[i] not in " \t":
            i += 1
        tokens.append(raw[start:i])
    return tokens


def _unquote(token: str) -> str:
    """Return the string value of a token, stripping the internal quoted-string marker."""
    if token.startswith("\0STR\0"):
        return token[len("\0STR\0"):]
    return token


def _is_quoted(token: str) -> bool:
    return token.startswith("\0STR\0")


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


def _split_source(tokens: list[str]) -> tuple[list[str], list[Provenance]]:
    """Slice off trailing `@ path[:line]` source annotations. Returns (body, sources).

    Multiple sources may appear (findings cite several). Each is `@` followed by one token.
    """
    sources: list[Provenance] = []
    body = list(tokens)
    while len(body) >= 2 and body[-2] == "@":
        tail_tok = body[-1]
        if _is_quoted(tail_tok):
            # quoted artifact is literal — never split for a line number
            artifact, line = _unquote(tail_tok), None
        else:
            target = _unquote(tail_tok)
            artifact, line = target, None
            if ":" in target:
                head, tail = target.rsplit(":", 1)
                if tail.isdigit():
                    artifact, line = head, int(tail)
        sources.insert(0, Provenance(artifact=artifact, line=line, extractor=TOF_EXTRACTOR))
        body = body[:-2]
    return body, sources


class TofParser:
    """Parses .tapeout text into a TapeoutDocument."""

    def __init__(self, text: str) -> None:
        self._lines = text.splitlines()
        self._doc: TapeoutDocument | None = None

    def parse(self) -> TapeoutDocument:
        version, subject_kind, subject_name, revision, top, start_idx = self._parse_header()
        ip: IpSnapshot | None = None
        soc: SocSnapshot | None = None
        binds: list[Bind] = []
        findings: list[Finding] = []
        if subject_kind == "ip":
            ip = IpSnapshot(name=subject_name or "", version=revision)
            soc = SocSnapshot()
        else:
            soc = SocSnapshot()

        last_register: Register | None = None
        last_field: Field | None = None
        self._pending_aliases: list[tuple[str, str]] = []
        for idx in range(start_idx, len(self._lines)):
            raw = self._lines[idx]
            line_no = idx + 1
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue

            # enum lines: 4 spaces indent (under a field)
            enum_indented = raw.startswith("    ") and not raw.startswith("     ")
            indented = raw.startswith("  ") and not raw.startswith("   ")
            body_tokens, sources = _split_source(_lex(line_no, raw.strip()))
            if not body_tokens:
                continue
            keyword = body_tokens[0]

            if keyword == "enum":
                if last_field is None:
                    raise TofParseError(line_no, "enum statement without a preceding field")
                if not enum_indented:
                    raise TofParseError(line_no, "enum statement must be indented four spaces")
                last_field.enumerations.append(self._parse_enum(line_no, body_tokens, sources))
                continue

            if keyword == "field":
                if last_register is None:
                    raise TofParseError(line_no, "field statement without a preceding register")
                if not indented:
                    raise TofParseError(line_no, "field statement must be indented two spaces")
                field = self._parse_field(line_no, body_tokens, sources)
                last_register.fields.append(field)
                last_field = field
                continue

            # Any non-field/non-enum statement ends the current register's field block.
            last_register = None
            last_field = None
            handler = self._dispatch(keyword)
            if handler is None:
                raise TofParseError(line_no, f"unknown statement '{keyword}'")
            result = handler(line_no, body_tokens, sources, ip, soc, binds, findings)
            if isinstance(result, Register):
                last_register = result

        self._apply_pending_aliases(ip, soc)
        binds[:] = _dedupe_binds(binds)

        # For ip-subject: drop scratch SoC container if no integration facts appeared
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
            binds=binds,
            findings=findings,
        )
        return self._doc

    # -- header ---------------------------------------------------------------

    def _parse_header(self) -> tuple[int, str, str | None, str | None, str | None, int]:
        idx = 0
        while idx < len(self._lines) and (
            not self._lines[idx].strip() or self._lines[idx].lstrip().startswith("#")
        ):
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

        while idx < len(self._lines) and (
            not self._lines[idx].strip() or self._lines[idx].lstrip().startswith("#")
        ):
            idx += 1
        if idx >= len(self._lines):
            raise TofParseError(line_no, "missing subject line (ip/soc) after header")

        subj_line_no = idx + 1
        subj = _Tokens(subj_line_no, self._lines[idx].strip())
        kind = subj.next()
        subject_name: str | None = None
        revision: str | None = None
        top: str | None = None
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
        else:
            raise TofParseError(subj_line_no, f"expected 'ip' or 'soc', got '{kind}'")
        idx += 1
        return version, kind, subject_name, revision, top, idx

    # -- dispatch -------------------------------------------------------------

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
            "bind": self._parse_bind,
            "finding": self._parse_finding,
        }.get(keyword)

    def _prov(self, sources: list[Provenance]) -> Provenance:
        if sources:
            return sources[0]
        return Provenance(artifact="", line=None, extractor=TOF_EXTRACTOR)

    # -- IP interface statements ---------------------------------------------

    def _parse_module(self, line_no, tokens, sources, ip, soc, binds, findings):
        # module <name> [ports N] [registers N] [interrupts N]
        # Purely informational counts — authoritative facts are individual statements.
        return None

    def _parse_bus(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
            BusInterface(name=name, protocol=protocol, direction=direction, base=base, size=size, source=self._prov(sources))
        )

    def _parse_port(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
                width = lsb + w  # [msb:0] -> width msb+1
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
                _parse_hex(line_no, t.next())  # composed word; recomputed from fields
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
                sw = self._access(line_no, t.next())
            elif attr == "hw":
                hw = self._access(line_no, t.next())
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
                usage_tok = _unquote(t.next())
                try:
                    usage = EnumUsage(usage_tok)
                except ValueError as exc:
                    raise TofParseError(line_no, f"unknown enum usage '{usage_tok}'") from exc
            else:
                raise TofParseError(line_no, f"unexpected enum attribute '{_unquote(tok)}'")
        return Enumeration(
            name=name,
            value=value,
            description=description,
            usage=usage,
            source=self._prov(sources) if sources else None,
        )

    def _access(self, line_no: int, token: str) -> AccessType:
        t = _unquote(token)
        if t not in _ACCESS_BY_TOKEN:
            raise TofParseError(line_no, f"unknown access '{t}'")
        return _ACCESS_BY_TOKEN[t]

    def _parse_interrupt(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        irq_obj = Interrupt(
            name=name, width=width, destination=dest, cpu_irq=irq, source=self._prov(sources)
        )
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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

    # -- SoC integration statements ------------------------------------------

    def _parse_connection(self, line_no, tokens, sources, ip, soc, binds, findings):
        # connection <inst>.<port> -> <net>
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
        t.expect("define")
        name = _unquote(t.next())
        t.expect("value")
        scalar = _scalar_from_token(t.next())
        value: int | str = scalar if isinstance(scalar, (int, str)) else str(scalar)
        if soc is not None:
            soc.firmware_defines.append(FirmwareDefine(name=name, value=value, source=self._prov(sources)))

    def _parse_assertion(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
        t.expect("irqmap")
        signal = _unquote(t.next())
        t.expect("irq")
        irq = _parse_int(line_no, t.next())
        if soc is not None:
            soc.interrupt_map.append(
                InterruptMapping(signal=signal, cpu_irq=irq, source=self._prov(sources))
            )

    def _parse_region(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
                AddressRegion(
                    name=name, base=base, size=size, owner=owner, source=self._prov(sources)
                )
            )

    def _parse_vplan(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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

    # -- protocol, blocks, files, clocks, modes, extensions -------------------

    def _parse_protocol(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
        t.expect("protocol")
        name = _unquote(t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected protocol attribute '{t.peek()}'")
        _host(ip, soc).protocols.append(Protocol(name=name, source=self._prov(sources)))

    def _parse_signal(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
                bus_tok = _unquote(t.next())
                dir_tok = _unquote(t.next())
                try:
                    bus_dir = BusDirection(bus_tok)
                except ValueError as exc:
                    raise TofParseError(line_no, f"unknown bus direction '{bus_tok}'") from exc
                try:
                    port_dir = PortDirection(dir_tok)
                except ValueError as exc:
                    raise TofParseError(line_no, f"unknown port direction '{dir_tok}'") from exc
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
            RegisterBlock(
                name=name, base=base, size=size, width=width, region=region, source=self._prov(sources)
            )
        )

    def _parse_fileset(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        _host(ip, soc).filesets.append(
            FileSet(name=name, view=view, language=language, source=self._prov(sources))
        )

    def _parse_file(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
        t.expect("file")
        path = _unquote(t.next())
        t.expect("fileset")
        fileset = _unquote(t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected file attribute '{t.peek()}'")
        _host(ip, soc).files.append(FileRef(path=path, fileset=fileset, source=self._prov(sources)))

    def _parse_clockdom(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
                edge_tok = _unquote(t.next())
                try:
                    edge = TimingEdge(edge_tok)
                except ValueError as exc:
                    raise TofParseError(line_no, f"unknown timing edge '{edge_tok}'") from exc
            elif attr == "kind":
                kind_tok = _unquote(t.next())
                try:
                    kind = TimingKind(kind_tok)
                except ValueError as exc:
                    raise TofParseError(line_no, f"unknown timing kind '{kind_tok}'") from exc
            else:
                raise TofParseError(line_no, f"unexpected timing attribute '{attr}'")
        _host(ip, soc).timings.append(
            PortTiming(
                port=port, clock=clock, delay=delay, edge=edge, kind=kind, source=self._prov(sources)
            )
        )

    def _parse_mode(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
        t.expect("access")
        field = _parse_field_ref(line_no, t.next())
        t.expect("sw")
        sw = self._access(line_no, t.next())
        mode = None
        while t.peek() is not None:
            attr = t.next()
            if attr == "mode":
                if mode is not None:
                    raise TofParseError(line_no, "access may have only one mode")
                mode = _unquote(t.next())
            else:
                raise TofParseError(line_no, f"unexpected access attribute '{attr}'")
        _host(ip, soc).field_accesses.append(
            FieldAccess(field=field, sw=sw, mode=mode, source=self._prov(sources))
        )

    def _parse_alias(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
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
        t = _Tokens(line_no, "")
        t.tokens = tokens
        t.expect("ext")
        t.expect("vendor")
        vendor = _unquote(t.next())
        t.expect("key")
        key = _unquote(t.next())
        t.expect("value")
        value = _scalar_from_token(t.next())
        if t.peek() is not None:
            raise TofParseError(line_no, f"unexpected ext attribute '{t.peek()}'")
        _host(ip, soc).extensions.append(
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

    # -- binds and findings ---------------------------------------------------

    def _parse_bind(self, line_no, tokens, sources, ip, soc, binds, findings):
        if "->" not in tokens:
            raise TofParseError(line_no, "bind missing '->'")
        arrow = tokens.index("->")
        if arrow < 2 or arrow + 1 >= len(tokens):
            raise TofParseError(line_no, "bind requires '<src> -> <target>'")
        source_ref = self._node_ref(line_no, tokens[1])
        target_ref = self._node_ref(line_no, tokens[arrow + 1])
        value = None
        confidence = None
        trust = BindTrust.CONFIRMED
        rest = tokens[arrow + 2:]
        i = 0
        while i < len(rest):
            attr = rest[i]
            if attr == "value":
                value = _parse_hex(line_no, rest[i + 1])
                i += 2
            elif attr == "confidence":
                confidence = float(_unquote(rest[i + 1]))
                i += 2
            elif attr in ("confirmed", "proposed"):
                trust = BindTrust(attr)
                i += 1
            else:
                raise TofParseError(line_no, f"unexpected bind attribute '{attr}'")
        binds.append(
            Bind(
                source=source_ref,
                target=target_ref,
                value=value,
                confidence=confidence,
                trust=trust,
                provenance=sources[0] if sources else None,
            )
        )

    def _node_ref(self, line_no: int, token: str) -> NodeRef:
        t = _unquote(token)
        if ":" not in t:
            raise TofParseError(line_no, f"node ref requires kind:name, got '{t}'")
        kind_s, name = t.split(":", 1)
        try:
            kind = NodeKind(kind_s)
        except ValueError as exc:
            raise TofParseError(line_no, f"unknown node kind '{kind_s}'") from exc
        return NodeRef(kind=kind, name=name)

    def _parse_finding(self, line_no, tokens, sources, ip, soc, binds, findings):
        t = _Tokens(line_no, "")
        t.tokens = tokens
        t.expect("finding")
        rule_id = _unquote(t.next())
        status_tok = _unquote(t.next())
        severity_tok = _unquote(t.next())
        if status_tok not in _STATUS_BY_TOKEN:
            raise TofParseError(line_no, f"unknown finding status '{status_tok}'")
        if severity_tok not in _SEVERITY_BY_TOKEN:
            raise TofParseError(line_no, f"unknown finding severity '{severity_tok}'")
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
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                status=_STATUS_BY_TOKEN[status_tok],
                severity=_SEVERITY_BY_TOKEN[severity_tok],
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
                requires_human_review=_STATUS_BY_TOKEN[status_tok] != FindingStatus.CONFIRMED,
                sources=sources,
            )
        )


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


def _host(ip: IpSnapshot | None, soc: SocSnapshot):
    """Attach a fact to the IP snapshot when present, otherwise the SoC snapshot."""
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
            bind.value,
            bind.trust,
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
    """Invert `_emit_scalar`: quoted -> str, bare dotted/exponent -> float, bare integral -> int."""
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
    """Parse a .tapeout document string into a TapeoutDocument. Raises TofParseError on any error."""
    return TofParser(text).parse()


def parse_file(path: str) -> TapeoutDocument:
    """Parse a .tapeout file from disk. Raises TofParseError on any error."""
    with open(path, "r", encoding="utf-8") as f:
        return parse_tapeout(f.read())


__all__ = ["TOF_VERSION", "TofParseError", "TofParser", "parse_file", "parse_tapeout"]
