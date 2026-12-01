from __future__ import annotations

from pydantic import BaseModel

from tof import rows as _rows
from tof._text import _hex, _quote, _quote_always, _quote_path
from tof.models import (
    TOF_VERSION,
    AccessType,
    Bind,
    BindTrust,
    BusInterface,
    ClaimFact,
    ClockDomain,
    Cluster,
    ConnectionStyle,
    CoverageFact,
    Event,
    EvidenceFact,
    FailSnapshot,
    FieldAccess,
    FileRef,
    FileSet,
    Finding,
    IpSnapshot,
    Mode,
    OmittedFact,
    Port,
    PortTiming,
    Protocol,
    ProtocolSignal,
    Provenance,
    Register,
    RegisterBlock,
    RegisterViewFact,
    SocSnapshot,
    TapeoutDocument,
    Ticket,
    TypedExtension,
    WaveSample,
)


def _src(prov: Provenance | None) -> str:
    if prov is None or not prov.artifact:
        return ""
    if ":" in prov.artifact:
        return f" @ {_quote_always(prov.artifact)}"
    if prov.line is not None:
        return f" @ {_quote_path(prov.artifact)}:{prov.line}"
    return f" @ {_quote_path(prov.artifact)}"


def _emit_scalar(value: float | str) -> str:
    if isinstance(value, bool):
        return str(int(value))
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value) if "." in repr(value) or "e" in repr(value) else f"{value}.0"
    return _quote_always(str(value))


def _bitrange(lsb: int, width: int) -> str:
    return f"[{lsb + width - 1}:{lsb}]"


def _blank_after(lines: list[str], chunk: list[str]) -> None:
    if chunk:
        lines.extend(chunk)
        lines.append("")


def _emit_registers(registers: list[Register]) -> list[str]:
    lines: list[str] = []
    for reg in sorted(registers, key=lambda r: (r.offset, r.name)):
        lines.append(_emit_register(reg))
        for field in sorted(reg.fields, key=lambda f: f.lsb):
            lines.append(_emit_field(field))
            for enum in field.enumerations:
                lines.append(_emit_enum(enum))
    return lines


def emit_ip(snapshot: IpSnapshot, top: str | None = None) -> str:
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

    _blank_after(lines, [_emit_bus_interface(bus) for bus in snapshot.bus_interfaces])
    _blank_after(lines, [_emit_port(port) for port in snapshot.ports])
    _blank_after(lines, _emit_registers(snapshot.registers))

    ext_lines = _emit_extended_facts(snapshot)
    if ext_lines:
        lines.extend(ext_lines)

    irq_lines: list[str] = []
    for irq in snapshot.interrupts:
        line = f"interrupt {_quote(irq.name)}"
        if irq.width != 1:
            line += f" width {irq.width}"
        if irq.destination:
            line += f" dest {_quote(irq.destination)}"
        if irq.cpu_irq is not None:
            line += f" irq {irq.cpu_irq}"
        irq_lines.append(line + _src(irq.source))
    _blank_after(lines, irq_lines)

    clk_rst: list[str] = [f"clock {_quote(clock.name)}{_src(clock.source)}" for clock in snapshot.clocks]
    clk_rst.extend(
        f"reset {_quote(reset.name)} polarity {reset.polarity.value}{_src(reset.source)}" for reset in snapshot.resets
    )
    _blank_after(lines, clk_rst)

    for param in snapshot.parameters:
        line = f"param {_quote(param.name)}"
        if param.value is not None:
            line += f" value {_emit_scalar(param.value)}"
        lines.append(line + _src(param.source))

    for inst in snapshot.instances:
        line = f"instance {_quote(inst.instance_name)} of {_quote(inst.module_name)}"
        for key, val in inst.parameter_overrides.items():
            line += f" override {_quote(key)} {_emit_scalar(val)}"
        lines.append(line + _src(inst.source))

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
    return line + _src(port.source)


def _emit_field(field) -> str:
    fline = f"  field {_quote(field.name)} {_bitrange(field.lsb, field.width)}"
    if field.reset is not None:
        fline += f" reset {_hex(field.reset, field.width)}"
    fline += f" sw {field.sw_access.value}"
    if field.hw_access != AccessType.NA:
        fline += f" hw {field.hw_access.value}"
    if field.alias_of:
        fline += f" alias_of {_quote(field.alias_of)}"
    if field.broadcast_to:
        fline += f" broadcast_to {_quote(field.broadcast_to)}"
    return fline + _src(field.source)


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
    return line + _src(reg.source)


def _emit_bus_interface(bus: BusInterface) -> str:
    line = f"bus {_quote(bus.name)} protocol {_quote(bus.protocol)} {bus.direction.value}"
    if bus.base is not None:
        line += f" base {_hex(bus.base)}"
    if bus.size is not None:
        line += f" size {_hex(bus.size)}"
    return line + _src(bus.source)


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
    return line + _src(sig.source)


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
    return line + _src(block.source)


def _emit_mode(mode: Mode) -> str:
    line = f"mode {_quote(mode.name)}"
    if mode.when_field is not None and mode.when_value is not None:
        line += f" when field:{mode.when_field} = {_hex(mode.when_value)}"
    return line + _src(mode.source)


def _emit_field_access(access: FieldAccess) -> str:
    line = f"access field:{access.field} sw {access.sw.value}"
    if access.mode:
        line += f" mode {_quote(access.mode)}"
    return line + _src(access.source)


def _emit_fileset(fileset: FileSet) -> str:
    line = f"fileset {_quote(fileset.name)}"
    if fileset.view:
        line += f" view {_quote(fileset.view)}"
    if fileset.language:
        line += f" language {_quote(fileset.language)}"
    return line + _src(fileset.source)


def _emit_file(ref: FileRef) -> str:
    return f"file {_quote(ref.path)} fileset {_quote(ref.fileset)}{_src(ref.source)}"


def _emit_clockdom(domain: ClockDomain) -> str:
    line = f"clockdom {_quote(domain.name)} signals {_quote(_join_list(domain.signals))}"
    if domain.module:
        line += f" module {_quote(domain.module)}"
    return line + _src(domain.source)


def _emit_timing(timing: PortTiming) -> str:
    line = f"timing port {_quote(timing.port)} clock {_quote(timing.clock)} delay {timing.delay}"
    if timing.edge is not None:
        line += f" edge {timing.edge.value}"
    if timing.kind is not None:
        line += f" kind {timing.kind.value}"
    return line + _src(timing.source)


def _emit_ext(ext: TypedExtension) -> str:
    return f"ext vendor {_quote(ext.vendor)} key {_quote(ext.key)} value {_emit_scalar(ext.value)}{_src(ext.source)}"


def _emit_extended_facts(snapshot: IpSnapshot | SocSnapshot) -> list[str]:
    lines: list[str] = []
    _blank_after(
        lines,
        [_emit_protocol(p) for p in sorted(snapshot.protocols, key=lambda p: p.name)]
        + [_emit_signal(s) for s in sorted(snapshot.protocol_signals, key=lambda s: (s.protocol, s.name))],
    )
    _blank_after(
        lines,
        [_emit_block(b) for b in sorted(snapshot.blocks, key=lambda b: (b.base is None, b.base or 0, b.name))],
    )
    _blank_after(
        lines,
        [_emit_mode(m) for m in sorted(snapshot.modes, key=lambda m: m.name)]
        + [_emit_field_access(a) for a in sorted(snapshot.field_accesses, key=lambda a: (a.field, a.mode or ""))],
    )
    _blank_after(
        lines,
        [_emit_fileset(fs) for fs in sorted(snapshot.filesets, key=lambda fs: fs.name)]
        + [_emit_file(f) for f in sorted(snapshot.files, key=lambda f: (f.fileset, f.path))],
    )
    _blank_after(lines, [_emit_clockdom(c) for c in sorted(snapshot.clock_domains, key=lambda c: c.name)])
    _blank_after(
        lines,
        [_emit_timing(t) for t in sorted(snapshot.timings, key=lambda t: (t.port, t.clock, t.delay))],
    )
    _blank_after(
        lines,
        [_emit_ext(e) for e in sorted(snapshot.extensions, key=lambda e: (e.vendor, e.key))],
    )
    return lines


def emit_soc(snapshot: SocSnapshot, name: str | None = None) -> str:
    lines: list[str] = [f"tapeout {TOF_VERSION}"]
    lines.append(f"soc {_quote(name)}" if name else "soc")
    lines.append("")

    port_lines = [_emit_port(port) for port in snapshot.wrapper_ports]
    port_lines.extend(
        f"reset {_quote(reset.name)} polarity {reset.polarity.value}{_src(reset.source)}"
        for reset in snapshot.wrapper_resets
    )
    _blank_after(lines, port_lines)

    inst_lines: list[str] = []
    for inst in snapshot.instantiations:
        line = f"instance {_quote(inst.instance_name)} of {_quote(inst.module_name)}"
        if inst.connection_style != ConnectionStyle.NAMED:
            line += f" style {inst.connection_style.value}"
        inst_lines.append(line + _src(inst.source))
        for conn in inst.connections:
            if conn.port_name and conn.net_expr:
                inst_lines.append(
                    f"connection {_quote(inst.instance_name)}.{conn.port_name} -> {_quote(conn.net_expr)}"
                )
    _blank_after(lines, inst_lines)
    _blank_after(lines, _emit_registers(snapshot.registers))

    ext_lines = _emit_extended_facts(snapshot)
    if ext_lines:
        lines.extend(ext_lines)

    lines.extend(emit_soc_integration_facts(snapshot))

    for assertion in snapshot.assertions:
        line = f"assertion {_quote(assertion.name)}"
        if assertion.referenced_signals:
            line += f" signals {_quote(_join_list(assertion.referenced_signals))}"
        if assertion.expected_values:
            line += f" expects {_quote(_join_pairs(assertion.expected_values))}"
        lines.append(line + _src(assertion.source))

    for item in snapshot.verification_plan_items:
        line = f"vplan {_quote(item.item_id)} {_quote(item.description)}"
        if item.referenced_signals:
            line += f" signals {_quote(_join_list(item.referenced_signals))}"
        if item.referenced_registers:
            line += f" registers {_quote(_join_list(item.referenced_registers))}"
        lines.append(line + _src(item.source))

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
    if bind.relation is not None:
        line += f" relation {bind.relation}"
    if bind.value is not None:
        line += f" value {_hex(bind.value)}"
    if bind.confidence is not None:
        # Mapping binds keep the exact value; legacy binds keep their old `:g` bytes.
        line += f" confidence {_probability(bind.confidence) if bind.method else f'{bind.confidence:g}'}"
    if bind.trust != BindTrust.CONFIRMED:
        line += f" {bind.trust.value}"
    if bind.producer:
        line += f" producer {_quote(bind.producer)}"
    if bind.valid_from:
        line += f" valid_from {_quote(bind.valid_from)}"
    if bind.valid_until:
        line += f" valid_until {_quote(bind.valid_until)}"
    line += _emit_bind_mapping(bind)
    for eid in bind.evidence_ids:
        line += f" evidence {eid}"
    return line + _src(bind.provenance) + _emit_bind_candidates(bind)


def _probability(value: float) -> str:
    """Shortest text that reads back as the same float (`0.8`, `0.123456789`, `1.0`)."""
    return repr(value)


def _emit_bind_mapping(bind: Bind) -> str:
    out = f" method {bind.method}" if bind.method else ""
    if bind.run:
        out += f" run {bind.run}"
    if bind.observed is not None:
        out += f" observed {bind.observed[0]}-{bind.observed[1]}"
    return out


def _emit_bind_candidates(bind: Bind) -> str:
    out = ""
    for cand in bind.ambiguous:
        out += f"\n  ambiguous {cand.target}"
        if cand.confidence is not None:
            out += f" confidence {_probability(cand.confidence)}"
    return out


def emit_finding(finding: Finding) -> str:
    line = f"finding {finding.rule_id} {finding.severity.value} {_quote_always(finding.title)}"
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
        lines.append(line + _src(region.source))
    return lines


def emit_review(
    candidate: IpSnapshot,
    findings: list[Finding],
    *,
    top: str | None = None,
    soc: SocSnapshot | None = None,
) -> str:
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


def emit_fail(snapshot: FailSnapshot, *, revision: str | None = None) -> str:
    """`revision` overrides `snapshot.revision`; `emit_document` passes the document revision through."""
    lines: list[str] = [f"tapeout {TOF_VERSION}"]
    header = f"fail {_quote(snapshot.test)}"
    rev = revision if revision is not None else snapshot.revision
    if rev is not None:
        header += f" revision {_quote(rev)}"
    if snapshot.seed is not None:
        header += f" seed {_quote(snapshot.seed)}"
    if snapshot.stage is not None:
        header += f" stage {snapshot.stage}"
    if snapshot.tool is not None:
        header += f" tool {_quote(snapshot.tool)}"
    lines.append(header)
    lines.append("")

    for event in snapshot.events:
        lines.append(_emit_event(event))
    for wave in snapshot.waves:
        lines.append(_emit_wave(wave))
    for fileset in snapshot.filesets:
        lines.append(_emit_fileset(fileset))
    for ref in snapshot.files:
        lines.append(_emit_file(ref))
    for ext in sorted(snapshot.extensions, key=lambda e: (e.vendor, e.key)):
        lines.append(_emit_ext(ext))
    if snapshot.tickets or snapshot.clusters:
        if snapshot.events or snapshot.waves or snapshot.filesets or snapshot.files or snapshot.extensions:
            lines.append("")
        for ticket in snapshot.tickets:
            lines.append(_emit_ticket(ticket))
        for cluster in snapshot.clusters:
            lines.append(_emit_cluster(cluster))

    return "\n".join(lines).rstrip("\n") + "\n"


def _emit_event(event: Event) -> str:
    line = f"event {event.severity}"
    if event.time is not None:
        line += f" time {event.time}"
    if event.component:
        line += f" component {_quote(event.component)}"
    if event.tag:
        line += f" tag {_quote(event.tag)}"
    if event.expected is not None:
        line += f" expected {_quote(event.expected)}"
    if event.actual is not None:
        line += f" actual {_quote(event.actual)}"
    if event.message is not None:
        line += f" message {_quote(event.message)}"
    return line + _src(event.source)


def _emit_wave(wave: WaveSample) -> str:
    line = f"wave {_quote(wave.signal)} time {wave.time} value {_quote(wave.value)}"
    if wave.run:
        line += f" run {wave.run}"
    if wave.phase:
        line += f" phase {wave.phase}"
    return line + _src(wave.source)


def _emit_ticket(ticket: Ticket) -> str:
    line = f"ticket blame {ticket.blame}"
    if ticket.confidence is not None:
        line += f" confidence {ticket.confidence:g}"
    if ticket.owner:
        line += f" owner {ticket.owner}"
    if ticket.cluster:
        line += f" cluster {_quote(ticket.cluster)}"
    if ticket.summary:
        line += f" summary {_quote_always(ticket.summary)}"
    return line + _src(ticket.source)


def _emit_cluster(cluster: Cluster) -> str:
    line = f"cluster {_quote(cluster.id)}"
    if cluster.count is not None:
        line += f" count {cluster.count}"
    if cluster.signature is not None:
        line += f" signature {_quote(cluster.signature)}"
    return line + _src(cluster.source)


def _emit_claim(claim: ClaimFact) -> str:
    if claim.validity in {"supported", "refuted"} and not claim.evidence_ids:
        raise ValueError("cannot emit validity supported/refuted without evidence")
    line = (
        f"claim {claim.claim_id} subject {_quote(claim.subject)} predicate {_quote(claim.predicate)} "
        f"value {_quote(claim.value)} validity {claim.validity}"
    )
    if claim.ownership:
        line += f" ownership {_quote(claim.ownership)}"
    if claim.scope:
        line += f" scope {_quote(claim.scope)}"
    if claim.revision:
        line += f" revision {_quote(claim.revision)}"
    if claim.producer:
        line += f" producer {_quote(claim.producer)}"
    for eid in claim.evidence_ids:
        line += f" evidence {eid}"
    return line + _src(claim.source)


def _emit_evidence(ev: EvidenceFact) -> str:
    cite = ev.wave_cite() or ev.cite
    line = f"evidence {ev.evidence_id} provenance {ev.provenance} cite {cite}"
    if ev.run:
        line += f" run {ev.run}"
    if ev.parent:
        line += f" parent {ev.parent}"
    if ev.note:
        line += f" note {_quote_always(ev.note)}"
    return line


def _emit_coverage(cov: CoverageFact) -> str:
    line = f"coverage {cov.coverage_id} tool {_quote(cov.tool)}"
    if cov.version:
        line += f" version {_quote(cov.version)}"
    if cov.testbench:
        line += f" testbench {_quote(cov.testbench)}"
    if cov.seed:
        line += f" seed {_quote(cov.seed)}"
    if cov.revision:
        line += f" revision {_quote(cov.revision)}"
    line += f" file {_quote_path(cov.file)}"
    for metric in cov.metrics:
        line += f" {metric.kind} {metric.hit}/{metric.total}"
    for artifact in cov.artifacts:
        line += f" artifact {_quote_path(artifact.path)} sha256 {artifact.sha256}"
    return line + _src(cov.source)


def _emit_regview(view: RegisterViewFact) -> str:
    line = f"regview {view.regview_id} view {view.view}"
    if view.golden:
        line += " golden"
    line += f" register {_quote(view.register_ref)}"
    if view.field_ref:
        line += f" field {_quote(view.field_ref)}"
    line += f" offset {_hex(view.offset)}"
    if view.bit is not None:
        line += f" bit {view.bit}"
    if view.access is not None:
        line += f" access {view.access.value}"
    for src in view.sources:
        line += _src(src)
    return line


def _emit_omitted(row: OmittedFact) -> str:
    line = f"omitted {row.ref} reason {_quote(row.reason)}"
    if row.classification:
        line += f" classification {_quote(row.classification)}"
    return line


def emit_row(spec: _rows.RowSpec, model: BaseModel) -> str:
    """One simulation-debug row and its two-space child rows, in the fixed field order of `spec`."""
    lines = [" ".join([spec.keyword, *_rows.write_fields(model, spec.fields)]) + _src(model.source)]
    for child in spec.children:
        for item in getattr(model, child.attr):
            lines.append("  " + " ".join([child.keyword, *_rows.write_fields(item, child.fields)]) + _src(item.source))
    return "\n".join(lines)


def _emit_rows(doc: TapeoutDocument, specs: tuple[_rows.RowSpec, ...]) -> list[str]:
    out: list[str] = []
    for spec in specs:
        models = getattr(doc, spec.doc_attr)
        if models:
            out.append("")
            out.extend(emit_row(spec, m) for m in models)
    return out


# Context rows come first; analysis rows follow the existing evidence sections and precede `omitted`/`finding`.
_CONTEXT_SPECS = (_rows.DESIGN, _rows.RUN)
_ANALYSIS_SPECS = tuple(s for s in _rows.ROW_SPECS if s not in _CONTEXT_SPECS)


def emit_document(doc: TapeoutDocument) -> str:
    if doc.subject_kind == "ip" and doc.ip is not None:
        base = emit_ip(doc.ip, top=doc.top)
    elif doc.subject_kind == "soc" and doc.soc is not None:
        base = emit_soc(doc.soc, name=doc.subject_name)
    elif doc.subject_kind == "fail" and doc.fail is not None:
        base = emit_fail(doc.fail, revision=doc.fail.revision or doc.revision)
    else:
        base = f"tapeout {TOF_VERSION}\n{doc.subject_kind}\n"

    extra: list[str] = []
    if doc.subject_kind == "ip" and doc.soc is not None:
        soc_lines = emit_soc_integration_facts(doc.soc)
        if soc_lines:
            extra.append("")
            extra.extend(soc_lines)
    extra.extend(_emit_rows(doc, _CONTEXT_SPECS))
    if doc.binds:
        extra.append("")
        extra.extend(emit_bind(b) for b in doc.binds)
    if doc.claims:
        extra.append("")
        extra.extend(_emit_claim(c) for c in doc.claims)
    if doc.evidence:
        extra.append("")
        extra.extend(_emit_evidence(e) for e in doc.evidence)
    if doc.coverage:
        extra.append("")
        extra.extend(_emit_coverage(c) for c in doc.coverage)
    if doc.regviews:
        extra.append("")
        extra.extend(_emit_regview(r) for r in doc.regviews)
    extra.extend(_emit_rows(doc, _ANALYSIS_SPECS))
    if doc.omitted:
        extra.append("")
        extra.extend(_emit_omitted(o) for o in doc.omitted)
    if doc.findings:
        extra.append("")
        extra.extend(emit_finding(f) for f in doc.findings)
    if extra:
        body = base.rstrip("\n")
        # A header-only base (no snapshot body) gets one blank line before the first fact section.
        sep = "\n\n" if body.count("\n") < 2 else "\n"
        return body + sep + "\n".join(extra).lstrip("\n") + "\n"
    return base


__all__ = [
    "emit_bind",
    "emit_document",
    "emit_fail",
    "emit_finding",
    "emit_ip",
    "emit_review",
    "emit_row",
    "emit_soc",
    "emit_soc_integration_facts",
]
