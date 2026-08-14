"""Emitter: typed snapshots + findings -> canonical .tapeout text.

The emitter is the inverse of the parser. `parse_tapeout(emit_*(x))` recovers the same facts,
and re-emitting is byte-stable (canonical form). Ordering is deterministic (by offset, then
name) so two runs on the same design produce identical output and clean git diffs.
"""

from __future__ import annotations

from tof.models import (
    TOF_VERSION,
    AccessType,
    Bind,
    BindTrust,
    BusInterface,
    ClockDomain,
    ConnectionStyle,
    FieldAccess,
    FileRef,
    FileSet,
    Finding,
    FindingSeverity,
    FindingStatus,
    IpSnapshot,
    Mode,
    Port,
    PortTiming,
    Protocol,
    ProtocolSignal,
    Provenance,
    Register,
    RegisterBlock,
    SocSnapshot,
    TapeoutDocument,
    TypedExtension,
)

_ACCESS_TOKEN = {
    AccessType.RW1C: "rw1c",
    AccessType.RW1S: "rw1s",
    AccessType.RW0C: "rw0c",
    AccessType.RW: "rw",
    AccessType.RO: "r",
    AccessType.WO: "w",
    AccessType.NA: "na",
}

_STATUS_TOKEN = {
    FindingStatus.CONFIRMED: "confirmed",
    FindingStatus.PROPOSED: "proposed",
    FindingStatus.UNKNOWN: "unknown",
}

_SEVERITY_TOKEN = {
    FindingSeverity.BLOCKING: "blocking",
    FindingSeverity.WARNING: "warning",
    FindingSeverity.INFO: "info",
}


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")


def _quote(value: str) -> str:
    """Quote an atom that would not survive as one unquoted tokenizer token.

    IEEE busType names contain hyphens (`AXI4-Lite`). The parser `_unquote`s protocol
    and name slots, so canonical emit quotes those. Dotted names (`axi_if.slave`) and
    comma lists stay bare — they are already one token and match the grammar.
    """
    if value == "" or any(c in value for c in ' \t"@-'):
        return f'"{_escape(value)}"'
    return value


def _quote_path(value: str) -> str:
    """Quote a source path only when whitespace, quotes, or @ would split the token.

    `@ path:line` is one tokenizer token. Quoting a hyphenated path would emit
    `@ "dma-upgrade.sv":1` (three tokens) and the parser would see a stray `@`.
    """
    if value == "" or any(c in value for c in ' \t"@'):
        return f'"{_escape(value)}"'
    return value


def _quote_always(value: str) -> str:
    """Always emit a double-quoted string."""
    return f'"{_escape(value)}"'


def _src(prov: Provenance | None) -> str:
    if prov is None or not prov.artifact:
        return ""
    if ":" in prov.artifact:
        return f" @ {_quote_always(prov.artifact)}"
    if prov.line is not None:
        return f" @ {_quote_path(prov.artifact)}:{prov.line}"
    return f" @ {_quote_path(prov.artifact)}"


def _emit_scalar(value: float | str) -> str:
    """Emit a param/define value so its TYPE survives the round-trip."""
    if isinstance(value, bool):
        return str(int(value))
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value) if "." in repr(value) or "e" in repr(value) else f"{value}.0"
    return _quote_always(str(value))


def _hex(value: int, width_bits: int = 32) -> str:
    """Fixed-width hex for register/reset words. Negative values are two's-complement masked."""
    nibbles = max(1, (width_bits + 3) // 4)
    if value < 0:
        value &= (1 << (nibbles * 4)) - 1
    return f"0x{value:0{nibbles}x}"


def _bitrange(lsb: int, width: int) -> str:
    return f"[{lsb + width - 1}:{lsb}]"


def emit_ip(snapshot: IpSnapshot, top: str | None = None) -> str:
    """Serialize an IpSnapshot to canonical .tapeout text."""
    lines: list[str] = [f"tapeout {TOF_VERSION}"]
    header = f"ip {_quote(snapshot.name)}"
    if snapshot.version:
        header += f" revision {_quote(snapshot.version)}"
    if top:
        header += f" top {_quote(top)}"
    lines.append(header)
    lines.append("")

    if top or snapshot.ports:
        module_name = top or snapshot.name
        lines.append(
            f"module {_quote(module_name)} ports {len(snapshot.ports)} "
            f"registers {len(snapshot.registers)} interrupts {len(snapshot.interrupts)}"
        )
        lines.append("")

    for bus in snapshot.bus_interfaces:
        lines.append(_emit_bus_interface(bus))
    if snapshot.bus_interfaces:
        lines.append("")

    for port in snapshot.ports:
        lines.append(_emit_port(port))
    if snapshot.ports:
        lines.append("")

    for reg in sorted(snapshot.registers, key=lambda r: (r.offset, r.name)):
        lines.append(_emit_register(reg))
        for field in sorted(reg.fields, key=lambda f: f.lsb):
            lines.append(_emit_field(field))
            for enum in field.enumerations:
                lines.append(_emit_enum(enum))
    if snapshot.registers:
        lines.append("")

    ext_lines = _emit_extended_facts(snapshot)
    if ext_lines:
        lines.extend(ext_lines)

    for irq in snapshot.interrupts:
        line = f"interrupt {_quote(irq.name)}"
        if irq.width != 1:
            line += f" width {irq.width}"
        if irq.destination:
            line += f" dest {_quote(irq.destination)}"
        if irq.cpu_irq is not None:
            line += f" irq {irq.cpu_irq}"
        line += _src(irq.source)
        lines.append(line)
    if snapshot.interrupts:
        lines.append("")

    for clock in snapshot.clocks:
        lines.append(f"clock {_quote(clock.name)}{_src(clock.source)}")
    for reset in snapshot.resets:
        lines.append(f"reset {_quote(reset.name)} polarity {reset.polarity.value}{_src(reset.source)}")
    if snapshot.clocks or snapshot.resets:
        lines.append("")

    for param in snapshot.parameters:
        line = f"param {_quote(param.name)}"
        if param.value is not None:
            line += f" value {_emit_scalar(param.value)}"
        line += _src(param.source)
        lines.append(line)

    for inst in snapshot.instances:
        line = f"instance {_quote(inst.instance_name)} of {_quote(inst.module_name)}"
        for key, val in inst.parameter_overrides.items():
            line += f" override {_quote(key)} {_emit_scalar(val)}"
        line += _src(inst.source)
        lines.append(line)

    return "\n".join(lines).rstrip("\n") + "\n"


def _emit_port(port: Port) -> str:
    line = f"port {_quote(port.name)} {port.direction.value}"
    if port.width > 1:
        line += f" {_bitrange(0, port.width)}"
    if port.bus:
        line += f" bus {_quote(port.bus)}"
    if port.role:
        line += f" role {_quote(port.role)}"
    if port.interface_type:
        iface = port.interface_type
        if port.modport:
            iface = f"{iface}.{port.modport}"
        line += f" interface {_quote(iface)}"
    if port.width_unresolved:
        line += " unresolved"
    line += _src(port.source)
    return line


def _emit_field(field) -> str:
    fline = f"  field {_quote(field.name)} {_bitrange(field.lsb, field.width)}"
    if field.reset is not None:
        fline += f" reset {_hex(field.reset, field.width)}"
    fline += f" sw {_ACCESS_TOKEN[field.sw_access]}"
    if field.hw_access != AccessType.NA:
        fline += f" hw {_ACCESS_TOKEN[field.hw_access]}"
    if field.alias_of:
        fline += f" alias_of {_quote(field.alias_of)}"
    if field.broadcast_to:
        fline += f" broadcast_to {_quote(field.broadcast_to)}"
    fline += _src(field.source)
    return fline


def _emit_enum(enum) -> str:
    line = f"    enum {_quote(enum.name)} {_hex(enum.value)}"
    if enum.description:
        line += f" {_quote_always(enum.description)}"
    if enum.usage:
        line += f" usage {enum.usage.value}"
    if enum.source:
        line += _src(enum.source)
    return line


def _emit_register(reg: Register) -> str:
    line = f"register {_quote(reg.name)} offset {_hex(reg.offset)}"
    if reg.width != 32:
        line += f" width {reg.width}"
    line += f" reset {_hex(reg.reset_word, reg.width)}"
    if reg.count is not None:
        line += f" count {reg.count}"
    if reg.stride is not None:
        line += f" stride {reg.stride}"
    if reg.block_path:
        line += f" block {_quote(reg.block_path)}"
    if reg.owner:
        line += f" owner {_quote(reg.owner)}"
    line += _src(reg.source)
    return line


def _emit_bus_interface(bus: BusInterface) -> str:
    line = f"bus {_quote(bus.name)} protocol {_quote(bus.protocol)} {bus.direction.value}"
    if bus.base is not None:
        line += f" base {_hex(bus.base)}"
    if bus.size is not None:
        line += f" size {_hex(bus.size)}"
    line += _src(bus.source)
    return line


def _emit_protocol(proto: Protocol) -> str:
    return f"protocol {_quote(proto.name)}{_src(proto.source)}"


def _emit_signal(sig: ProtocolSignal) -> str:
    line = f"signal {_quote(sig.name)} protocol {_quote(sig.protocol)}"
    for role in sig.on:
        line += f" on {role.bus_direction.value} {role.direction.value}"
    if sig.width is not None:
        line += f" width {sig.width}"
    if sig.presence is not None:
        line += f" {sig.presence.value}"
    line += _src(sig.source)
    return line


def _emit_block(block: RegisterBlock) -> str:
    line = f"block {_quote(block.name)}"
    if block.base is not None:
        line += f" base {_hex(block.base)}"
    if block.size is not None:
        line += f" size {_hex(block.size)}"
    if block.width is not None:
        line += f" width {block.width}"
    if block.region:
        line += f" region {_quote(block.region)}"
    line += _src(block.source)
    return line


def _emit_mode(mode: Mode) -> str:
    line = f"mode {_quote(mode.name)}"
    if mode.when_field is not None and mode.when_value is not None:
        line += f" when field:{mode.when_field} = {_hex(mode.when_value)}"
    line += _src(mode.source)
    return line


def _emit_field_access(access: FieldAccess) -> str:
    line = f"access field:{access.field} sw {_ACCESS_TOKEN[access.sw]}"
    if access.mode:
        line += f" mode {_quote(access.mode)}"
    line += _src(access.source)
    return line


def _emit_fileset(fileset: FileSet) -> str:
    line = f"fileset {_quote(fileset.name)}"
    if fileset.view:
        line += f" view {_quote(fileset.view)}"
    if fileset.language:
        line += f" language {_quote(fileset.language)}"
    line += _src(fileset.source)
    return line


def _emit_file(ref: FileRef) -> str:
    return f"file {_quote(ref.path)} fileset {_quote(ref.fileset)}{_src(ref.source)}"


def _emit_clockdom(domain: ClockDomain) -> str:
    line = f"clockdom {_quote(domain.name)} signals {_quote(_join_list(domain.signals))}"
    if domain.module:
        line += f" module {_quote(domain.module)}"
    line += _src(domain.source)
    return line


def _emit_timing(timing: PortTiming) -> str:
    line = f"timing port {_quote(timing.port)} clock {_quote(timing.clock)} delay {timing.delay}"
    if timing.edge is not None:
        line += f" edge {timing.edge.value}"
    if timing.kind is not None:
        line += f" kind {timing.kind.value}"
    line += _src(timing.source)
    return line


def _emit_ext(ext: TypedExtension) -> str:
    return (
        f"ext vendor {_quote(ext.vendor)} key {_quote(ext.key)} "
        f"value {_emit_scalar(ext.value)}{_src(ext.source)}"
    )


def _emit_extended_facts(snapshot: IpSnapshot | SocSnapshot) -> list[str]:
    """Emit protocol/block/mode/fileset/clock/timing/ext facts in a stable order."""
    lines: list[str] = []

    proto_lines = [_emit_protocol(p) for p in sorted(snapshot.protocols, key=lambda p: p.name)]
    proto_lines.extend(
        _emit_signal(s) for s in sorted(snapshot.protocol_signals, key=lambda s: (s.protocol, s.name))
    )
    if proto_lines:
        lines.extend(proto_lines)
        lines.append("")

    block_lines = [
        _emit_block(b)
        for b in sorted(snapshot.blocks, key=lambda b: (b.base is None, b.base or 0, b.name))
    ]
    if block_lines:
        lines.extend(block_lines)
        lines.append("")

    mode_lines = [_emit_mode(m) for m in sorted(snapshot.modes, key=lambda m: m.name)]
    mode_lines.extend(
        _emit_field_access(a)
        for a in sorted(snapshot.field_accesses, key=lambda a: (a.field, a.mode or ""))
    )
    if mode_lines:
        lines.extend(mode_lines)
        lines.append("")

    file_lines = [_emit_fileset(fs) for fs in sorted(snapshot.filesets, key=lambda fs: fs.name)]
    file_lines.extend(
        _emit_file(f) for f in sorted(snapshot.files, key=lambda f: (f.fileset, f.path))
    )
    if file_lines:
        lines.extend(file_lines)
        lines.append("")

    clock_lines = [_emit_clockdom(c) for c in sorted(snapshot.clock_domains, key=lambda c: c.name)]
    if clock_lines:
        lines.extend(clock_lines)
        lines.append("")

    timing_lines = [
        _emit_timing(t) for t in sorted(snapshot.timings, key=lambda t: (t.port, t.clock, t.delay))
    ]
    if timing_lines:
        lines.extend(timing_lines)
        lines.append("")

    ext_lines = [
        _emit_ext(e) for e in sorted(snapshot.extensions, key=lambda e: (e.vendor, e.key))
    ]
    if ext_lines:
        lines.extend(ext_lines)
        lines.append("")

    return lines


def emit_soc(snapshot: SocSnapshot, name: str | None = None) -> str:
    """Serialize a SocSnapshot to canonical .tapeout text."""
    lines: list[str] = [f"tapeout {TOF_VERSION}"]
    lines.append(f"soc {_quote(name)}" if name else "soc")
    lines.append("")

    for port in snapshot.wrapper_ports:
        lines.append(_emit_port(port))

    for reset in snapshot.wrapper_resets:
        lines.append(f"reset {_quote(reset.name)} polarity {reset.polarity.value}{_src(reset.source)}")
    if snapshot.wrapper_ports or snapshot.wrapper_resets:
        lines.append("")

    for inst in snapshot.instantiations:
        line = f"instance {_quote(inst.instance_name)} of {_quote(inst.module_name)}"
        if inst.connection_style != ConnectionStyle.NAMED:
            line += f" style {inst.connection_style.value}"
        line += _src(inst.source)
        lines.append(line)
        for conn in inst.connections:
            if conn.port_name and conn.net_expr:
                lines.append(
                    f"connection {_quote(inst.instance_name)}.{conn.port_name} -> {_quote(conn.net_expr)}"
                )
    if snapshot.instantiations:
        lines.append("")

    for reg in sorted(snapshot.registers, key=lambda r: (r.offset, r.name)):
        lines.append(_emit_register(reg))
        for field in sorted(reg.fields, key=lambda f: f.lsb):
            lines.append(_emit_field(field))
            for enum in field.enumerations:
                lines.append(_emit_enum(enum))
    if snapshot.registers:
        lines.append("")

    ext_lines = _emit_extended_facts(snapshot)
    if ext_lines:
        lines.extend(ext_lines)

    for define in snapshot.firmware_defines:
        val_tok = _hex(define.value) if isinstance(define.value, int) else _quote_always(str(define.value))
        lines.append(f"define {_quote(define.name)} value {val_tok}{_src(define.source)}")

    for mapping in snapshot.interrupt_map:
        lines.append(f"irqmap {_quote(mapping.signal)} irq {mapping.cpu_irq}{_src(mapping.source)}")

    for region in snapshot.address_regions:
        line = f"region {_quote(region.name)} base {_hex(region.base)} size {_hex(region.size)}"
        if region.owner:
            line += f" owner {_quote(region.owner)}"
        line += _src(region.source)
        lines.append(line)

    for assertion in snapshot.assertions:
        line = f"assertion {_quote(assertion.name)}"
        if assertion.referenced_signals:
            line += f" signals {_quote(_join_list(assertion.referenced_signals))}"
        if assertion.expected_values:
            line += f" expects {_quote(_join_pairs(assertion.expected_values))}"
        line += _src(assertion.source)
        lines.append(line)

    for item in snapshot.verification_plan_items:
        line = f"vplan {_quote(item.item_id)} {_quote(item.description)}"
        if item.referenced_signals:
            line += f" signals {_quote(_join_list(item.referenced_signals))}"
        if item.referenced_registers:
            line += f" registers {_quote(_join_list(item.referenced_registers))}"
        line += _src(item.source)
        lines.append(line)

    return "\n".join(lines).rstrip("\n") + "\n"


def _join_list(items: list[str]) -> str:
    for item in items:
        if "," in item:
            raise ValueError(f".tapeout cannot represent a comma inside a list member: {item!r}")
    return ",".join(items)


def _join_pairs(pairs: dict[str, int | str]) -> str:
    out = []
    for k, v in pairs.items():
        vs = str(v)
        if any(c in k for c in ",=") or any(c in vs for c in ",="):
            raise ValueError(f".tapeout cannot represent ','/'=' inside an expects pair: {k}={vs}")
        out.append(f"{k}={vs}")
    return ",".join(out)


def emit_bind(bind: Bind) -> str:
    line = f"bind {bind.source} -> {bind.target}"
    if bind.value is not None:
        line += f" value {_hex(bind.value)}"
    if bind.confidence is not None:
        line += f" confidence {bind.confidence:g}"
    if bind.trust == BindTrust.PROPOSED:
        line += " proposed"
    line += _src(bind.provenance)
    return line


def emit_finding(finding: Finding) -> str:
    line = (
        f"finding {finding.rule_id} {_STATUS_TOKEN[finding.status]} "
        f"{_SEVERITY_TOKEN[finding.severity]} {_quote_always(finding.title)}"
    )
    if finding.before is not None:
        line += f" before {_quote(str(finding.before))}"
    if finding.after is not None:
        line += f" after {_quote(str(finding.after))}"
    if finding.register_ref:
        line += f" register {_quote(finding.register_ref)}"
    if finding.field_ref:
        line += f" field {_quote(finding.field_ref)}"
    if finding.port_ref:
        line += f" port {_quote(finding.port_ref)}"
    if finding.reset_ref:
        line += f" reset_sig {_quote(finding.reset_ref)}"
    if finding.candidate_reset_ref:
        line += f" candidate_reset_sig {_quote(finding.candidate_reset_ref)}"
    if finding.register_offset is not None:
        line += f" offset {_hex(finding.register_offset)}"
    if finding.register_offset_after is not None:
        line += f" offset_after {_hex(finding.register_offset_after)}"
    if finding.confidence is not None:
        line += f" confidence {finding.confidence:g}"
    if finding.reason_codes:
        line += f" reasons {_quote(_join_list(finding.reason_codes))}"
    if finding.description and finding.description != finding.title:
        line += f" desc {_quote_always(finding.description)}"
    for src in finding.sources:
        line += _src(src)
    return line


def emit_soc_integration_facts(soc: SocSnapshot) -> list[str]:
    lines: list[str] = []
    for define in soc.firmware_defines:
        val_tok = _hex(define.value) if isinstance(define.value, int) else _quote_always(str(define.value))
        lines.append(f"define {_quote(define.name)} value {val_tok}{_src(define.source)}")
    for mapping in soc.interrupt_map:
        lines.append(f"irqmap {_quote(mapping.signal)} irq {mapping.cpu_irq}{_src(mapping.source)}")
    for region in soc.address_regions:
        line = f"region {_quote(region.name)} base {_hex(region.base)} size {_hex(region.size)}"
        if region.owner:
            line += f" owner {_quote(region.owner)}"
        line += _src(region.source)
        lines.append(line)
    return lines


def emit_review(
    candidate: IpSnapshot,
    findings: list[Finding],
    *,
    top: str | None = None,
    soc: SocSnapshot | None = None,
) -> str:
    """Emit a full review as a .tapeout contract: candidate IP facts + SoC integration facts + findings."""
    base = emit_ip(candidate, top=top)
    sections: list[str] = []
    if soc is not None:
        soc_lines = emit_soc_integration_facts(soc)
        if soc_lines:
            sections.append("\n".join(soc_lines))
    if findings:
        sections.append("\n".join(emit_finding(f) for f in findings))
    if not sections:
        return base
    return base.rstrip("\n") + "\n\n" + "\n\n".join(sections) + "\n"


def emit_document(doc: TapeoutDocument) -> str:
    """Emit a full TapeoutDocument (subject + binds + findings) to canonical text."""
    if doc.subject_kind == "ip" and doc.ip is not None:
        base = emit_ip(doc.ip, top=doc.top)
    elif doc.subject_kind == "soc" and doc.soc is not None:
        base = emit_soc(doc.soc, name=doc.subject_name)
    else:
        base = f"tapeout {TOF_VERSION}\n{doc.subject_kind}\n"

    extra: list[str] = []
    if doc.subject_kind == "ip" and doc.soc is not None:
        soc_lines = emit_soc_integration_facts(doc.soc)
        if soc_lines:
            extra.append("")
            extra.extend(soc_lines)
    if doc.binds:
        extra.append("")
        extra.extend(emit_bind(b) for b in doc.binds)
    if doc.findings:
        extra.append("")
        extra.extend(emit_finding(f) for f in doc.findings)
    if extra:
        return base.rstrip("\n") + "\n" + "\n".join(extra).lstrip("\n") + "\n"
    return base


__all__ = [
    "emit_bind",
    "emit_document",
    "emit_finding",
    "emit_ip",
    "emit_review",
    "emit_soc",
    "emit_soc_integration_facts",
]
