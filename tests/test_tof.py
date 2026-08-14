"""Tests for the TOF parser and emitter.

Asserts STRUCTURED facts survive round-trips (offsets, reset words, field geometry,
bind trust tiers, finding refs). Canonical form must be a fixed point.
"""

from pathlib import Path

import pytest

from tof import (
    Bind,
    BindTrust,
    Finding,
    FindingSeverity,
    FindingStatus,
    NodeKind,
    NodeRef,
    Provenance,
    TofParseError,
    emit_bind,
    emit_document,
    emit_finding,
    emit_ip,
    emit_soc,
    parse_tapeout,
)
from tof.models import (
    AccessType,
    AddressRegion,
    AssertionRef,
    Clock,
    ClockDomain,
    ConnectionStyle,
    Enumeration,
    EnumUsage,
    Field,
    FieldAccess,
    FileRef,
    FileSet,
    FirmwareDefine,
    Interrupt,
    InterruptMapping,
    IpInstance,
    IpSnapshot,
    Mode,
    ModuleInstantiation,
    Parameter,
    Port,
    PortConnection,
    PortDirection,
    PortTiming,
    Protocol,
    ProtocolSignal,
    ProtocolSignalOn,
    Register,
    RegisterBlock,
    Reset,
    ResetPolarity,
    SignalPresence,
    SocSnapshot,
    TimingEdge,
    TimingKind,
    TypedExtension,
    VerificationPlanItem,
)

EXAMPLE_FILE = Path(__file__).parent.parent / "examples" / "dma_review.tapeout"


# ---------------------------------------------------------------------------
# Round-trip tests
# ---------------------------------------------------------------------------


def _prov(artifact="test.sv", line=1):
    return Provenance(artifact=artifact, line=line, extractor="test")


def test_ip_snapshot_roundtrip_registers():
    """Registers, fields, offsets, and reset words survive parse(emit(x))."""
    snap = IpSnapshot(
        name="dma",
        version="2.0",
        registers=[
            Register(
                name="CTRL",
                offset=0x0,
                block_path="regs",
                source=_prov("r.rdl", 10),
                fields=[
                    Field(name="EN", lsb=0, width=1, reset=1, sw_access=AccessType.RW, source=_prov("r.rdl", 11)),
                    Field(name="MODE", lsb=1, width=2, reset=0, sw_access=AccessType.RW, source=_prov("r.rdl", 12)),
                ],
            ),
            Register(
                name="STATUS",
                offset=0x4,
                block_path="regs",
                source=_prov("r.rdl", 20),
                fields=[
                    Field(name="BUSY", lsb=0, width=1, reset=0, sw_access=AccessType.RO, hw_access=AccessType.WO, source=_prov("r.rdl", 21)),
                ],
            ),
        ],
    )
    doc = parse_tapeout(emit_ip(snap, top="dma_top"))
    assert doc.ip is not None
    assert doc.top == "dma_top"
    orig = {r.qualified_name: r for r in snap.registers}
    back = {r.qualified_name: r for r in doc.ip.registers}
    assert set(orig) == set(back)
    for name, reg in orig.items():
        assert back[name].offset == reg.offset
        assert back[name].reset_word == reg.reset_word
        for f in reg.fields:
            bf = back[name].get_field(f.name)
            assert bf is not None
            assert (bf.lsb, bf.width, bf.reset) == (f.lsb, f.width, f.reset)


def test_ip_snapshot_roundtrip_ports():
    snap = IpSnapshot(
        name="dma",
        ports=[
            Port(name="clk_i", direction=PortDirection.INPUT, width=1, source=_prov()),
            Port(name="data_o", direction=PortDirection.OUTPUT, width=64, source=_prov()),
            Port(name="bus_io", direction=PortDirection.INOUT, width=32, source=_prov()),
            Port(name="weird", direction=PortDirection.INPUT, width=8, width_unresolved=True, source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    back = {p.name: p for p in doc.ip.ports}
    assert back["clk_i"].direction == PortDirection.INPUT
    assert back["clk_i"].width == 1
    assert back["data_o"].width == 64
    assert back["bus_io"].direction == PortDirection.INOUT
    assert back["weird"].width_unresolved is True


def test_ip_snapshot_roundtrip_interrupts():
    snap = IpSnapshot(
        name="dma",
        interrupts=[
            Interrupt(name="done_irq", width=1, destination="plic", cpu_irq=7, source=_prov()),
            Interrupt(name="err_irq", width=4, source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    assert len(doc.ip.interrupts) == 2
    by_name = {i.name: i for i in doc.ip.interrupts}
    assert by_name["done_irq"].destination == "plic"
    assert by_name["done_irq"].cpu_irq == 7
    assert by_name["err_irq"].width == 4


def test_ip_snapshot_roundtrip_clocks_resets():
    snap = IpSnapshot(
        name="dma",
        clocks=[Clock(name="clk_i", source=_prov()), Clock(name="clk_axi", source=_prov())],
        resets=[
            Reset(name="rst_ni", polarity=ResetPolarity.ACTIVE_LOW, source=_prov()),
            Reset(name="por", polarity=ResetPolarity.ACTIVE_HIGH, source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    assert {c.name for c in doc.ip.clocks} == {"clk_i", "clk_axi"}
    assert {r.name: r.polarity for r in doc.ip.resets} == {
        "rst_ni": ResetPolarity.ACTIVE_LOW,
        "por": ResetPolarity.ACTIVE_HIGH,
    }


def test_ip_snapshot_roundtrip_params():
    snap = IpSnapshot(
        name="dma",
        parameters=[
            Parameter(name="WIDTH", value=32, source=_prov()),
            Parameter(name="NAME", value="wide_bus", source=_prov()),
            Parameter(name="SCALE", value=1.5, source=_prov()),
            Parameter(name="NUMSTR", value="42", source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    back = {p.name: p.value for p in doc.ip.parameters}
    assert back["WIDTH"] == 32 and isinstance(back["WIDTH"], int)
    assert back["NAME"] == "wide_bus"
    assert back["SCALE"] == 1.5 and isinstance(back["SCALE"], float)
    assert back["NUMSTR"] == "42" and isinstance(back["NUMSTR"], str)


def test_ip_instance_overrides_roundtrip():
    snap = IpSnapshot(
        name="dma",
        instances=[
            IpInstance(
                module_name="sha2",
                instance_name="u_sha2",
                parameter_overrides={"Width": "256", "Mode": "fast"},
                source=_prov(),
            )
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    inst = doc.ip.instances[0]
    assert inst.module_name == "sha2"
    assert inst.instance_name == "u_sha2"
    assert inst.parameter_overrides == {"Width": "256", "Mode": "fast"}


def test_soc_snapshot_roundtrip():
    soc = SocSnapshot(
        wrapper_ports=[Port(name="ext_clk", direction=PortDirection.INPUT, source=_prov())],
        wrapper_resets=[Reset(name="sys_rst_n", polarity=ResetPolarity.ACTIVE_LOW, source=_prov())],
        firmware_defines=[
            FirmwareDefine(name="DMA_BASE", value=0x40000000, source=_prov()),
            FirmwareDefine(name="DMA_NAME", value="primary", source=_prov()),
        ],
        interrupt_map=[InterruptMapping(signal="irq_o", cpu_irq=7, source=_prov())],
        address_regions=[AddressRegion(name="dma_region", base=0x40000000, size=0x1000, owner="dma", source=_prov())],
        instantiations=[
            ModuleInstantiation(
                module_name="dma_top",
                instance_name="u_dma",
                connection_style=ConnectionStyle.NAMED,
                connections=[PortConnection(port_name="clk_i", net_expr="sys_clk")],
                source=_prov(),
            )
        ],
        assertions=[AssertionRef(name="a_ctrl_en", referenced_signals=["ctrl_en", "rst_n"], expected_values={"ctrl_en": 1}, source=_prov())],
        verification_plan_items=[VerificationPlanItem(item_id="VP-001", description="Check reset", referenced_signals=["rst_n"], referenced_registers=["CTRL"], source=_prov())],
    )
    doc = parse_tapeout(emit_soc(soc, name="test_soc"))
    assert doc.subject_kind == "soc"
    assert doc.subject_name == "test_soc"
    s = doc.soc
    assert len(s.wrapper_ports) == 1
    assert s.wrapper_ports[0].name == "ext_clk"
    assert len(s.wrapper_resets) == 1
    assert s.firmware_defines[0].value == 0x40000000
    assert s.firmware_defines[1].value == "primary"
    assert s.interrupt_map[0].cpu_irq == 7
    assert s.address_regions[0].base == 0x40000000
    assert s.address_regions[0].size == 0x1000
    assert s.address_regions[0].owner == "dma"
    assert s.instantiations[0].connections[0].net_expr == "sys_clk"
    assert s.assertions[0].expected_values == {"ctrl_en": 1}
    assert s.verification_plan_items[0].item_id == "VP-001"


def test_connection_style_preserved():
    soc = SocSnapshot(
        instantiations=[
            ModuleInstantiation(
                module_name="dma",
                instance_name="u_dma",
                connection_style=ConnectionStyle.POSITIONAL,
                source=_prov(),
            )
        ]
    )
    doc = parse_tapeout(emit_soc(soc, name="s"))
    assert doc.soc.instantiations[0].connection_style == ConnectionStyle.POSITIONAL


def test_canonical_form_is_fixed_point():
    snap = IpSnapshot(
        name="dma",
        version="1.0",
        ports=[Port(name="clk", direction=PortDirection.INPUT, source=_prov())],
        registers=[
            Register(name="R", offset=0x0, source=_prov(), fields=[
                Field(name="F", lsb=0, width=8, reset=0xFF, sw_access=AccessType.RW, source=_prov()),
            ]),
        ],
    )
    c1 = emit_document(parse_tapeout(emit_ip(snap, top="dma")))
    c2 = emit_document(parse_tapeout(c1))
    assert c1 == c2


# ---------------------------------------------------------------------------
# Bind tests
# ---------------------------------------------------------------------------


def test_bind_trust_tier_roundtrip():
    b = Bind(
        source=NodeRef(kind=NodeKind.FIELD, name="dma.CONTROL.EN"),
        target=NodeRef(kind=NodeKind.DEFINE, name="DMA_CONTROL_EN_MASK"),
        value=0x1,
        confidence=0.88,
        trust=BindTrust.PROPOSED,
        provenance=Provenance(artifact="dma_regs.h", line=27, extractor="fw"),
    )
    text = f"tapeout 1\nsoc test\n\n{emit_bind(b)}\n"
    doc = parse_tapeout(text)
    assert len(doc.binds) == 1
    got = doc.binds[0]
    assert got.trust == BindTrust.PROPOSED
    assert got.value == 0x1
    assert got.confidence == pytest.approx(0.88)
    assert str(got.source) == "field:dma.CONTROL.EN"
    assert str(got.target) == "define:DMA_CONTROL_EN_MASK"


def test_bind_confirmed_default():
    text = "tapeout 1\nsoc s\n\nbind register:X -> define:Y\n"
    doc = parse_tapeout(text)
    assert doc.binds[0].trust == BindTrust.CONFIRMED


# ---------------------------------------------------------------------------
# Finding tests
# ---------------------------------------------------------------------------


def test_finding_id_preserved():
    f = Finding(
        rule_id="REG-001",
        title="CONTROL.EN reset changed",
        status=FindingStatus.CONFIRMED,
        severity=FindingSeverity.BLOCKING,
        description="reset changed",
        before="0",
        after="1",
        register_ref="dma.CONTROL",
        field_ref="EN",
        sources=[Provenance(artifact="dma.rdl", line=87, extractor="rdl")],
    )
    text = f"tapeout 1\nsoc test\n\n{emit_finding(f)}\n"
    doc = parse_tapeout(text)
    assert len(doc.findings) == 1
    assert doc.findings[0].finding_id == f.finding_id
    assert doc.findings[0].status == FindingStatus.CONFIRMED
    assert doc.findings[0].severity == FindingSeverity.BLOCKING


def test_finding_candidate_reset_ref_stable():
    f = Finding(
        rule_id="WRAPPER-RST",
        title="Wrapper reset polarity mismatch: rst_n",
        status=FindingStatus.CONFIRMED,
        severity=FindingSeverity.BLOCKING,
        description="x",
        reset_ref="rst",
        candidate_reset_ref="rst_n",
        register_offset=0x10,
        register_offset_after=0x14,
        sources=[Provenance(artifact="w.sv", line=118, extractor="x")],
    )
    text = f"tapeout 1\nsoc test\n\n{emit_finding(f)}\n"
    doc = parse_tapeout(text)
    assert doc.findings[0].finding_id == f.finding_id
    assert doc.findings[0].candidate_reset_ref == "rst_n"
    assert doc.findings[0].register_offset == 0x10
    assert doc.findings[0].register_offset_after == 0x14


def test_finding_reason_codes_and_description():
    f = Finding(
        rule_id="FW-001",
        title="Stale firmware define",
        status=FindingStatus.PROPOSED,
        severity=FindingSeverity.WARNING,
        description="The header offset no longer matches the candidate IP register map.",
        reason_codes=["value_collision_ambiguity", "config_binding"],
        register_ref="dma.SRC_ADDR",
    )
    doc = parse_tapeout(f"tapeout 1\nsoc s\n\n{emit_finding(f)}\n")
    got = doc.findings[0]
    assert got.reason_codes == ["value_collision_ambiguity", "config_binding"]
    assert got.description == "The header offset no longer matches the candidate IP register map."
    assert got.description != got.title


def test_finding_title_always_quoted():
    """A whitespace-free title must still be quoted in output."""
    f = Finding(
        rule_id="REG-001",
        title="Reset_changed",
        status=FindingStatus.CONFIRMED,
        severity=FindingSeverity.BLOCKING,
        description="x",
        register_ref="dma.CONTROL",
    )
    text = f"tapeout 1\nip dma\n\n{emit_finding(f)}\n"
    doc = parse_tapeout(text)
    assert doc.findings[0].title == "Reset_changed"


# ---------------------------------------------------------------------------
# Error handling tests
# ---------------------------------------------------------------------------


def test_empty_document_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("")


def test_only_comments_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("# just a comment\n# another\n")


def test_missing_header_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("ip dma\nport clk input\n")


def test_unknown_statement_raises():
    with pytest.raises(TofParseError) as exc:
        parse_tapeout("tapeout 1\nip dma\n\nbogus foo bar\n")
    assert "unknown statement" in str(exc.value)


def test_field_without_register_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\n  field EN [0:0] sw rw\n")


def test_unsupported_version_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 99\nip dma\n")


def test_invalid_hex_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nregister R offset notahex\n")


def test_register_missing_offset_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nregister R width 32\n")


def test_interrupt_in_soc_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nsoc s\n\ninterrupt irq_o\n")


def test_clock_in_soc_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nsoc s\n\nclock clk_i\n")


def test_param_in_soc_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nsoc s\n\nparam W value 8\n")


def test_connection_in_ip_raises():
    with pytest.raises(TofParseError) as exc:
        parse_tapeout("tapeout 1\nip dma\n\nconnection u_dma.irq_o -> irq_net\n")
    assert "only valid in a soc document" in str(exc.value)


def test_malformed_bind_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nsoc s\n\nbind register:a ->\n")


def test_malformed_clock_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nclock\n")


def test_malformed_connection_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nsoc s\n\nconnection\n")


def test_unterminated_string_raises():
    with pytest.raises(TofParseError):
        parse_tapeout('tapeout 1\nip dma\n\nregister "unterminated offset 0x0\n')


def test_bitrange_msb_less_than_lsb_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nregister R offset 0x0\n  field F [0:7] sw rw\n")


def test_unknown_access_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nregister R offset 0x0\n  field F [0:0] sw bogus\n")


def test_unknown_node_kind_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nsoc s\n\nbind bogus:x -> register:y\n")


def test_finding_title_not_quoted_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nfinding REG-001 confirmed blocking bare_title\n")


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


def test_zero_offset_register():
    doc = parse_tapeout("tapeout 1\nip dma\n\nregister R offset 0x0\n")
    assert doc.ip.registers[0].offset == 0


def test_wide_field():
    doc = parse_tapeout("tapeout 1\nip dma\n\nregister R offset 0x0 width 64\n  field DATA [63:0] reset 0xdeadbeefcafebabe sw rw\n")
    assert doc.ip.registers[0].width == 64
    assert doc.ip.registers[0].fields[0].width == 64
    assert doc.ip.registers[0].fields[0].reset == 0xDEADBEEFCAFEBABE


def test_escaped_chars_in_strings():
    doc = parse_tapeout('tapeout 1\nip "my\\"design"\n')
    assert doc.subject_name == 'my"design'


def test_provenance_with_colon_not_truncated():
    """An artifact path containing ':' must not be split into path + line."""
    reg = Register(name="R", offset=0, block_path="b", source=Provenance(artifact="weird:123", line=None, extractor="x"), fields=[
        Field(name="F", lsb=0, width=1, reset=0, sw_access=AccessType.RW, source=Provenance(artifact="weird:123", line=None, extractor="x")),
    ])
    back = parse_tapeout(emit_soc(SocSnapshot(registers=[reg]), name="s")).soc.registers[0]
    assert back.source.artifact == "weird:123"
    assert back.source.line is None


def test_connection_in_soc_parses():
    doc = parse_tapeout("tapeout 1\nsoc s\n\nconnection u_dma.irq_o -> irq_net\n")
    insts = doc.soc.instantiations
    assert len(insts) == 1
    assert insts[0].instance_name == "u_dma"
    assert insts[0].connections[0].port_name == "irq_o"
    assert insts[0].connections[0].net_expr == "irq_net"


def test_soc_firmware_define_types():
    soc = SocSnapshot(
        firmware_defines=[
            FirmwareDefine(name="HEX_VAL", value=0x40000000, source=_prov()),
            FirmwareDefine(name="STR_VAL", value="dma0", source=_prov()),
        ]
    )
    doc = parse_tapeout(emit_soc(soc, name="s"))
    back = {d.name: d.value for d in doc.soc.firmware_defines}
    assert back["HEX_VAL"] == 0x40000000
    assert back["STR_VAL"] == "dma0"


def test_field_hw_access_survives():
    reg = Register(
        name="CTRL", offset=0x0, block_path="blk", source=_prov(),
        fields=[Field(name="EN", lsb=0, width=1, reset=0, sw_access=AccessType.RO, hw_access=AccessType.WO, source=_prov())],
    )
    doc = parse_tapeout(emit_soc(SocSnapshot(registers=[reg]), name="soc"))
    back_field = doc.soc.registers[0].fields[0]
    assert back_field.sw_access == AccessType.RO
    assert back_field.hw_access == AccessType.WO


def test_assertion_separator_in_value_raises():
    """Comma inside assertion expects value has no escaping — must raise."""
    soc = SocSnapshot(
        assertions=[AssertionRef(name="a", expected_values={"mode": "one,two"}, source=_prov())]
    )
    with pytest.raises(ValueError):
        emit_soc(soc, name="s")


def test_ip_subject_drops_empty_soc():
    """An ip document with no SoC integration facts has soc=None."""
    doc = parse_tapeout("tapeout 1\nip dma\n\nport clk input\n")
    assert doc.ip is not None
    assert doc.soc is None


def test_ip_subject_keeps_soc_when_defines_present():
    """An ip document with firmware defines retains the SoC container."""
    doc = parse_tapeout("tapeout 1\nip dma\n\ndefine DMA_BASE value 0x40000000\n")
    assert doc.soc is not None
    assert doc.soc.firmware_defines[0].value == 0x40000000


def test_example_file_parses():
    """The shipped example file must parse without error."""
    if not EXAMPLE_FILE.exists():
        pytest.skip("example file not present")
    doc = parse_tapeout(EXAMPLE_FILE.read_text())
    assert doc.subject_kind == "ip"
    assert doc.ip is not None
    assert len(doc.ip.registers) == 7
    assert len(doc.findings) == 5
    assert len(doc.binds) == 4
    assert len(doc.ip.bus_interfaces) == 2
    assert len(doc.ip.protocols) == 1
    assert len(doc.ip.protocol_signals) == 1
    assert len(doc.ip.blocks) == 1
    assert len(doc.ip.filesets) == 1
    assert len(doc.ip.files) == 1
    assert len(doc.ip.clock_domains) == 1
    assert len(doc.ip.modes) == 1
    assert len(doc.ip.field_accesses) == 1
    start = doc.ip.get_register("CONTROL").get_field("START")
    assert start.broadcast_to is None
    assert start.alias_of == "dma_regs.CONTROL.EN"
    error = doc.ip.get_register("STATUS").get_field("ERROR")
    assert error.broadcast_to == "dma_regs.STATUS.DONE"


def test_comments_and_blank_lines_ignored():
    text = """# header comment
tapeout 1

# subject
ip dma

# some ports
port clk input

# end
"""
    doc = parse_tapeout(text)
    assert doc.ip is not None
    assert len(doc.ip.ports) == 1


def test_region_owner_optional():
    doc = parse_tapeout("tapeout 1\nsoc s\n\nregion dma base 0x1000 size 0x100\n")
    assert doc.soc.address_regions[0].owner is None
    assert doc.soc.address_regions[0].base == 0x1000


def test_multiple_sources_on_finding():
    """Findings can have multiple @ annotations."""
    text = 'tapeout 1\nip dma\n\nfinding REG-001 confirmed blocking "test" @ a.sv:1 @ b.sv:2\n'
    doc = parse_tapeout(text)
    assert len(doc.findings[0].sources) == 2
    assert doc.findings[0].sources[0].artifact == "a.sv"
    assert doc.findings[0].sources[1].artifact == "b.sv"
    assert doc.findings[0].sources[1].line == 2


# ---------------------------------------------------------------------------
# Bus interface tests
# ---------------------------------------------------------------------------


def test_bus_interface_roundtrip():
    """Bus interface with protocol, direction, base, and size survives round-trip."""
    from tof.models import BusDirection, BusInterface

    snap = IpSnapshot(
        name="periph",
        bus_interfaces=[
            BusInterface(name="axi_s", protocol="axi4_lite", direction=BusDirection.SLAVE, base=0x40001000, size=0x1000, source=_prov()),
            BusInterface(name="apb_m", protocol="apb", direction=BusDirection.MASTER, source=_prov()),
        ],
        ports=[
            Port(name="awaddr", direction=PortDirection.INPUT, width=12, bus="axi_s", source=_prov()),
            Port(name="awvalid", direction=PortDirection.INPUT, width=1, bus="axi_s", source=_prov()),
            Port(name="awready", direction=PortDirection.OUTPUT, width=1, bus="axi_s", source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    assert len(doc.ip.bus_interfaces) == 2
    by_name = {b.name: b for b in doc.ip.bus_interfaces}
    assert by_name["axi_s"].protocol == "axi4_lite"
    assert by_name["axi_s"].direction == BusDirection.SLAVE
    assert by_name["axi_s"].base == 0x40001000
    assert by_name["axi_s"].size == 0x1000
    assert by_name["apb_m"].protocol == "apb"
    assert by_name["apb_m"].direction == BusDirection.MASTER
    assert by_name["apb_m"].base is None
    assert by_name["apb_m"].size is None
    # ports carry bus ref
    ports = {p.name: p for p in doc.ip.ports}
    assert ports["awaddr"].bus == "axi_s"
    assert ports["awvalid"].bus == "axi_s"


def test_bus_interface_parse_inline():
    """Parse bus interface from raw text."""
    text = """\
tapeout 1
ip dma

bus axi_s protocol axi4_lite slave base 0x40001000 size 0x1000
port awaddr input [11:0] bus axi_s
port awvalid input bus axi_s
"""
    doc = parse_tapeout(text)
    assert len(doc.ip.bus_interfaces) == 1
    assert doc.ip.bus_interfaces[0].name == "axi_s"
    assert doc.ip.ports[0].bus == "axi_s"
    assert doc.ip.ports[1].bus == "axi_s"


def test_bus_in_soc_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nsoc s\n\nbus apb_s protocol apb slave\n")


def test_ieee_hyphenated_protocol_roundtrip():
    """IP-XACT busType @name is an atom (AXI4-Lite), not a snake_case identifier.

    Bare `AXI4-Lite` still parses (tokenizer runs until whitespace). Canonical emit quotes
    it so the token is not an identifier-shaped accident.
    """
    from tof.models import BusDirection, BusInterface

    snap = IpSnapshot(
        name="axi_lite_slave",
        bus_interfaces=[
            BusInterface(name="s_axi", protocol="AXI4-Lite", direction=BusDirection.SLAVE, source=_prov()),
        ],
        ports=[
            Port(name="s_axi_awvalid", direction=PortDirection.INPUT, bus="s_axi", role="AWVALID", source=_prov()),
        ],
    )
    text = emit_ip(snap)
    assert 'bus s_axi protocol "AXI4-Lite" slave' in text
    doc = parse_tapeout(text)
    assert doc.ip.bus_interfaces[0].protocol == "AXI4-Lite"
    assert doc.ip.ports[0].role == "AWVALID"
    assert emit_document(parse_tapeout(text)) == emit_document(doc)

    bare = "tapeout 1\nip x\n\nbus s_axi protocol AXI4-Lite slave\nport s_axi_awvalid input bus s_axi role AWVALID\n"
    parsed = parse_tapeout(bare)
    assert parsed.ip.bus_interfaces[0].protocol == "AXI4-Lite"
    assert 'protocol "AXI4-Lite"' in emit_ip(parsed.ip)


# ---------------------------------------------------------------------------
# Register array tests
# ---------------------------------------------------------------------------


def test_register_array_roundtrip():
    """Register count and stride survive round-trip."""
    snap = IpSnapshot(
        name="dma",
        registers=[
            Register(name="TX_DATA", offset=0x100, count=16, stride=4, source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    reg = doc.ip.registers[0]
    assert reg.name == "TX_DATA"
    assert reg.offset == 0x100
    assert reg.count == 16
    assert reg.stride == 4


def test_register_array_parse_inline():
    text = "tapeout 1\nip dma\n\nregister TX_DATA offset 0x100 count 16 stride 4 reset 0x00000000\n  field DATA [7:0] reset 0x00 sw rw\n"
    doc = parse_tapeout(text)
    reg = doc.ip.registers[0]
    assert reg.count == 16
    assert reg.stride == 4
    assert reg.fields[0].name == "DATA"


def test_register_without_array_attrs():
    """Backward compat: registers without count/stride still parse fine."""
    text = "tapeout 1\nip dma\n\nregister CTRL offset 0x0\n  field EN [0:0] reset 0x0 sw rw\n"
    doc = parse_tapeout(text)
    assert doc.ip.registers[0].count is None
    assert doc.ip.registers[0].stride is None


# ---------------------------------------------------------------------------
# Field enumeration tests
# ---------------------------------------------------------------------------


def test_field_enum_roundtrip():
    """Field enumerations with values and descriptions survive round-trip."""
    from tof.models import Enumeration

    snap = IpSnapshot(
        name="dma",
        registers=[
            Register(
                name="STATUS",
                offset=0x04,
                source=_prov(),
                fields=[
                    Field(
                        name="STATE",
                        lsb=0,
                        width=4,
                        reset=0,
                        sw_access=AccessType.RO,
                        source=_prov(),
                        enumerations=[
                            Enumeration(name="IDLE", value=0x0, description="DMA is idle"),
                            Enumeration(name="RUNNING", value=0x1, description="Transfer in progress"),
                            Enumeration(name="DONE", value=0x2, description="Transfer complete"),
                            Enumeration(name="ERROR", value=0x3, description="Error occurred"),
                        ],
                    ),
                ],
            ),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    field = doc.ip.registers[0].fields[0]
    assert field.name == "STATE"
    assert len(field.enumerations) == 4
    by_name = {e.name: e for e in field.enumerations}
    assert by_name["IDLE"].value == 0
    assert by_name["IDLE"].description == "DMA is idle"
    assert by_name["RUNNING"].value == 1
    assert by_name["ERROR"].value == 3
    assert by_name["ERROR"].description == "Error occurred"


def test_field_enum_parse_inline():
    text = """\
tapeout 1
ip dma

register STATUS offset 0x04
  field STATE [3:0] reset 0x0 sw r
    enum IDLE 0x0 "DMA is idle"
    enum RUNNING 0x1 "Transfer in progress"
    enum DONE 0x2
"""
    doc = parse_tapeout(text)
    field = doc.ip.registers[0].fields[0]
    assert len(field.enumerations) == 3
    assert field.enumerations[0].name == "IDLE"
    assert field.enumerations[0].description == "DMA is idle"
    assert field.enumerations[2].name == "DONE"
    assert field.enumerations[2].description is None


def test_enum_without_field_raises():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\n    enum FOO 0x0\n")


def test_field_enum_canonical_fixed_point():
    """Enum round-trip is a fixed point."""
    from tof.models import Enumeration

    snap = IpSnapshot(
        name="dma",
        registers=[
            Register(
                name="CTRL",
                offset=0x0,
                source=_prov(),
                fields=[
                    Field(
                        name="MODE",
                        lsb=0,
                        width=2,
                        reset=0,
                        sw_access=AccessType.RW,
                        source=_prov(),
                        enumerations=[
                            Enumeration(name="OFF", value=0x0, description="Disabled"),
                            Enumeration(name="ON", value=0x1),
                        ],
                    ),
                ],
            ),
        ],
    )
    c1 = emit_document(parse_tapeout(emit_ip(snap)))
    c2 = emit_document(parse_tapeout(c1))
    assert c1 == c2


# ---------------------------------------------------------------------------
# Backward compatibility
# ---------------------------------------------------------------------------


def test_existing_example_still_parses():
    """The original example without new features parses correctly (backward compat)."""
    if not EXAMPLE_FILE.exists():
        pytest.skip("example file not present")
    doc = parse_tapeout(EXAMPLE_FILE.read_text())
    assert doc.subject_kind == "ip"
    assert doc.ip is not None
    # new fields default to None/empty for registers without array attrs
    for reg in doc.ip.registers:
        for field in reg.fields:
            # enumerations is always a list (possibly non-empty for the new example)
            assert isinstance(field.enumerations, list)
    for port in doc.ip.ports:
        # bus is either set or None
        assert port.bus is None or isinstance(port.bus, str)
    assert isinstance(doc.ip.bus_interfaces, list)


# ---------------------------------------------------------------------------
# emit_document round-trip (ip + soc integration facts + binds + findings)
# ---------------------------------------------------------------------------


def test_emit_document_preserves_soc_facts_in_ip_doc():
    """emit_document on an ip-subject doc with SoC facts must preserve them."""
    if not EXAMPLE_FILE.exists():
        pytest.skip("example file not present")
    text = EXAMPLE_FILE.read_text()
    doc = parse_tapeout(text)
    assert doc.soc is not None
    c1 = emit_document(doc)
    doc2 = parse_tapeout(c1)
    assert doc2.soc is not None
    assert len(doc2.soc.firmware_defines) == len(doc.soc.firmware_defines)
    assert len(doc2.soc.interrupt_map) == len(doc.soc.interrupt_map)
    assert len(doc2.soc.address_regions) == len(doc.soc.address_regions)
    c2 = emit_document(doc2)
    assert c1 == c2


def test_emit_document_fixed_point_full_example():
    """The example file is a fixed-point under emit_document(parse(...))."""
    if not EXAMPLE_FILE.exists():
        pytest.skip("example file not present")
    text = EXAMPLE_FILE.read_text()
    c1 = emit_document(parse_tapeout(text))
    c2 = emit_document(parse_tapeout(c1))
    assert c1 == c2


# ---------------------------------------------------------------------------
# Line 0 provenance (falsy line number)
# ---------------------------------------------------------------------------


def test_provenance_line_zero_preserved():
    """Line number 0 must not be dropped (it is falsy but valid)."""
    reg = Register(
        name="R", offset=0, source=Provenance(artifact="file.sv", line=0, extractor="x"),
        fields=[Field(name="F", lsb=0, width=1, reset=0, sw_access=AccessType.RW, source=Provenance(artifact="file.sv", line=0, extractor="x"))],
    )
    snap = IpSnapshot(name="t", registers=[reg])
    doc = parse_tapeout(emit_ip(snap))
    assert doc.ip.registers[0].source.line == 0
    assert doc.ip.registers[0].source.artifact == "file.sv"


# ---------------------------------------------------------------------------
# SoC wrapper port bus attribute round-trip
# ---------------------------------------------------------------------------


def test_soc_wrapper_port_bus_attribute():
    """Bus attribute on SoC wrapper ports must survive round-trip."""
    soc = SocSnapshot(
        wrapper_ports=[
            Port(name="awaddr", direction=PortDirection.INPUT, width=12, bus="apb_s", source=_prov()),
            Port(name="weird", direction=PortDirection.INPUT, width=8, width_unresolved=True, source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_soc(soc, name="test"))
    assert doc.soc.wrapper_ports[0].bus == "apb_s"
    assert doc.soc.wrapper_ports[1].width_unresolved is True


# ---------------------------------------------------------------------------
# Mixed line endings
# ---------------------------------------------------------------------------


def test_crlf_line_endings_parse():
    """CRLF line endings must not break the parser."""
    text = "tapeout 1\r\nip dma\r\n\r\nport clk input\r\n"
    doc = parse_tapeout(text)
    assert doc.ip is not None
    assert len(doc.ip.ports) == 1
    assert doc.ip.ports[0].name == "clk"


# ---------------------------------------------------------------------------
# Protocol, signal, port role / interface
# ---------------------------------------------------------------------------


def test_protocol_and_signal_roundtrip():
    from tof.models import BusDirection

    snap = IpSnapshot(
        name="dma",
        protocols=[Protocol(name="axi4_lite", source=_prov())],
        protocol_signals=[
            ProtocolSignal(
                name="AWVALID",
                protocol="axi4_lite",
                on=[
                    ProtocolSignalOn(bus_direction=BusDirection.MASTER, direction=PortDirection.OUTPUT),
                    ProtocolSignalOn(bus_direction=BusDirection.SLAVE, direction=PortDirection.INPUT),
                ],
                width=1,
                presence=SignalPresence.REQUIRED,
                source=_prov(),
            ),
            ProtocolSignal(
                name="BREADY",
                protocol="axi4_lite",
                on=[ProtocolSignalOn(bus_direction=BusDirection.SLAVE, direction=PortDirection.OUTPUT)],
                presence=SignalPresence.OPTIONAL,
                source=_prov(),
            ),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    assert [p.name for p in doc.ip.protocols] == ["axi4_lite"]
    by_name = {s.name: s for s in doc.ip.protocol_signals}
    assert by_name["AWVALID"].protocol == "axi4_lite"
    assert by_name["AWVALID"].width == 1
    assert by_name["AWVALID"].presence == SignalPresence.REQUIRED
    assert [(r.bus_direction, r.direction) for r in by_name["AWVALID"].on] == [
        (BusDirection.MASTER, PortDirection.OUTPUT),
        (BusDirection.SLAVE, PortDirection.INPUT),
    ]
    assert by_name["BREADY"].presence == SignalPresence.OPTIONAL
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1


def test_port_role_and_interface_roundtrip():
    snap = IpSnapshot(
        name="dma",
        ports=[
            Port(
                name="awvalid_i",
                direction=PortDirection.INPUT,
                bus="axi_s",
                role="AWVALID",
                interface_type="axi_if",
                modport="slave",
                source=_prov(),
            ),
            Port(
                name="foo",
                direction=PortDirection.OUTPUT,
                width=32,
                interface_type="axi_if",
                source=_prov(),
            ),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    by_name = {p.name: p for p in doc.ip.ports}
    assert by_name["awvalid_i"].role == "AWVALID"
    assert by_name["awvalid_i"].interface_type == "axi_if"
    assert by_name["awvalid_i"].modport == "slave"
    assert by_name["awvalid_i"].bus == "axi_s"
    assert by_name["foo"].interface_type == "axi_if"
    assert by_name["foo"].modport is None
    text = emit_ip(snap)
    assert "interface axi_if.slave" in text
    assert "interface axi_if\n" in text or "interface axi_if " in text
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1


def test_port_interface_parse_inline():
    text = "tapeout 1\nip dma\n\nport foo input interface axi_if.master\n"
    doc = parse_tapeout(text)
    port = doc.ip.ports[0]
    assert port.interface_type == "axi_if"
    assert port.modport == "master"


# ---------------------------------------------------------------------------
# Register block, fileset, file, clockdom, timing, ext
# ---------------------------------------------------------------------------


def test_block_fileset_clockdom_timing_ext_roundtrip():
    snap = IpSnapshot(
        name="dma",
        blocks=[
            RegisterBlock(name="dma_regs.csr", base=0x0, size=0x1000, width=32, region="dma_regs", source=_prov()),
        ],
        filesets=[FileSet(name="rtl", view="synthesis", language="systemverilog", source=_prov())],
        files=[FileRef(path="rtl/dma_top.sv", fileset="rtl", source=_prov())],
        clock_domains=[
            ClockDomain(name="clk_i", signals=["src_addr_o", "dst_addr_o", "data_o"], module="dma_top", source=_prov()),
        ],
        timings=[
            PortTiming(
                port="data_i",
                clock="clk_i",
                delay=40,
                edge=TimingEdge.RISE,
                kind=TimingKind.MAX,
                source=_prov(),
            ),
        ],
        extensions=[
            TypedExtension(vendor="tapeout", key="irq_identity", value="controller_connectivity", source=_prov()),
            TypedExtension(vendor="tapeout", key="priority", value=3, source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    block = doc.ip.blocks[0]
    assert block.name == "dma_regs.csr"
    assert block.base == 0x0
    assert block.size == 0x1000
    assert block.width == 32
    assert block.region == "dma_regs"
    assert doc.ip.filesets[0].view == "synthesis"
    assert doc.ip.filesets[0].language == "systemverilog"
    assert doc.ip.files[0].path == "rtl/dma_top.sv"
    assert doc.ip.files[0].fileset == "rtl"
    assert doc.ip.clock_domains[0].signals == ["src_addr_o", "dst_addr_o", "data_o"]
    assert doc.ip.clock_domains[0].module == "dma_top"
    timing = doc.ip.timings[0]
    assert timing.port == "data_i"
    assert timing.clock == "clk_i"
    assert timing.delay == 40
    assert timing.edge == TimingEdge.RISE
    assert timing.kind == TimingKind.MAX
    by_key = {e.key: e.value for e in doc.ip.extensions}
    assert by_key["irq_identity"] == "controller_connectivity"
    assert by_key["priority"] == 3 and isinstance(by_key["priority"], int)
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1


def test_timing_delay_bounds():
    parse_tapeout("tapeout 1\nip dma\n\ntiming port data_i clock clk_i delay 0\n")
    parse_tapeout("tapeout 1\nip dma\n\ntiming port data_i clock clk_i delay 100\n")
    with pytest.raises(TofParseError) as exc:
        parse_tapeout("tapeout 1\nip dma\n\ntiming port data_i clock clk_i delay 101\n")
    assert "0-100" in str(exc.value)
    with pytest.raises(TofParseError) as exc:
        parse_tapeout("tapeout 1\nip dma\n\ntiming port data_i clock clk_i delay 101\n")
    assert exc.value.line_no == 4


def test_timing_delay_negative_fails():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\ntiming port data_i clock clk_i delay -1\n")


# ---------------------------------------------------------------------------
# Mode, access, alias, enum usage, field alias/broadcast
# ---------------------------------------------------------------------------


def test_mode_when_equality_roundtrip():
    snap = IpSnapshot(
        name="dma",
        modes=[Mode(name="SECURE", when_field="CONTROL.LOCK", when_value=0x1, source=_prov())],
        field_accesses=[
            FieldAccess(field="CONTROL.KEY", sw=AccessType.RW, mode="SECURE", source=_prov()),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    mode = doc.ip.modes[0]
    assert mode.name == "SECURE"
    assert mode.when_field == "CONTROL.LOCK"
    assert mode.when_value == 0x1
    access = doc.ip.field_accesses[0]
    assert access.field == "CONTROL.KEY"
    assert access.sw == AccessType.RW
    assert access.mode == "SECURE"
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1


def test_mode_when_junk_expression_fails():
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nmode SECURE when field:CONTROL.LOCK > 0x1\n")
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nmode SECURE when CONTROL.LOCK = 0x1\n")
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nmode SECURE when field:CONTROL.LOCK == 0x1\n")
    with pytest.raises(TofParseError):
        parse_tapeout("tapeout 1\nip dma\n\nmode SECURE when field:CONTROL.LOCK != 0x0\n")
    with pytest.raises(TofParseError, match="only one when"):
        parse_tapeout(
            "tapeout 1\nip dma\n\nmode SECURE when field:CONTROL.LOCK = 0x1 when field:CONTROL.EN = 0x1\n"
        )


def test_mode_without_when_roundtrip():
    snap = IpSnapshot(name="dma", modes=[Mode(name="DEBUG", source=_prov())])
    doc = parse_tapeout(emit_ip(snap))
    assert doc.ip.modes[0].name == "DEBUG"
    assert doc.ip.modes[0].when_field is None
    assert doc.ip.modes[0].when_value is None


def test_alias_stmt_lowers_to_bind():
    text = """\
tapeout 1
ip dma

register CTRL offset 0x0
  field EN [0:0] sw rw
  field SHADOW [1:1] sw r
alias field:CTRL.SHADOW of field:CTRL.EN
"""
    doc = parse_tapeout(text)
    assert len(doc.binds) == 1
    bind = doc.binds[0]
    assert bind.source.kind == NodeKind.FIELD
    assert bind.source.name == "CTRL.SHADOW"
    assert bind.target.kind == NodeKind.FIELD
    assert bind.target.name == "CTRL.EN"
    assert bind.trust == BindTrust.CONFIRMED
    shadow = doc.ip.registers[0].get_field("SHADOW")
    assert shadow is not None
    assert shadow.alias_of == "CTRL.EN"
    c1 = emit_document(doc)
    doc2 = parse_tapeout(c1)
    assert doc2.ip.registers[0].get_field("SHADOW").alias_of == "CTRL.EN"
    assert any(
        b.source.name.endswith("SHADOW") and b.target.name.endswith("EN") for b in doc2.binds
    )
    assert emit_document(doc2) == c1


def test_field_alias_of_and_broadcast_to_roundtrip():
    snap = IpSnapshot(
        name="dma",
        registers=[
            Register(
                name="CTRL",
                offset=0x0,
                source=_prov(),
                fields=[
                    Field(name="EN", lsb=0, width=1, reset=0, sw_access=AccessType.RW, source=_prov()),
                    Field(
                        name="SHADOW",
                        lsb=1,
                        width=1,
                        reset=0,
                        sw_access=AccessType.RO,
                        alias_of="CTRL.EN",
                        source=_prov(),
                    ),
                    Field(
                        name="IRQ_SET",
                        lsb=2,
                        width=1,
                        reset=0,
                        sw_access=AccessType.RW1S,
                        broadcast_to="CTRL.EN",
                        source=_prov(),
                    ),
                ],
            ),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    fields = {f.name: f for f in doc.ip.registers[0].fields}
    assert fields["SHADOW"].alias_of == "CTRL.EN"
    assert fields["IRQ_SET"].broadcast_to == "CTRL.EN"
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1


def test_enum_usage_roundtrip():
    snap = IpSnapshot(
        name="dma",
        registers=[
            Register(
                name="STATUS",
                offset=0x4,
                source=_prov(),
                fields=[
                    Field(
                        name="STATE",
                        lsb=0,
                        width=2,
                        reset=0,
                        sw_access=AccessType.RO,
                        source=_prov(),
                        enumerations=[
                            Enumeration(name="IDLE", value=0x0, description="idle", usage=EnumUsage.READ),
                            Enumeration(name="GO", value=0x1, usage=EnumUsage.WRITE),
                            Enumeration(name="BOTH", value=0x2, usage=EnumUsage.READ_WRITE),
                        ],
                    ),
                ],
            ),
        ],
    )
    doc = parse_tapeout(emit_ip(snap))
    by_name = {e.name: e for e in doc.ip.registers[0].fields[0].enumerations}
    assert by_name["IDLE"].usage == EnumUsage.READ
    assert by_name["GO"].usage == EnumUsage.WRITE
    assert by_name["BOTH"].usage == EnumUsage.READ_WRITE
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1


# ---------------------------------------------------------------------------
# New node kinds on bind
# ---------------------------------------------------------------------------


def test_bind_bus_node_kind():
    doc = parse_tapeout("tapeout 1\nip dma\n\nbind bus:axi_s -> bus:noc_m0 confirmed\n")
    assert doc.binds[0].source.kind == NodeKind.BUS
    assert doc.binds[0].source.name == "axi_s"
    assert doc.binds[0].target.kind == NodeKind.BUS
    assert doc.binds[0].target.name == "noc_m0"


def test_bind_new_node_kinds_parse():
    kinds = ("protocol", "mode", "fileset", "block", "file")
    for kind in kinds:
        doc = parse_tapeout(f"tapeout 1\nip dma\n\nbind {kind}:a -> {kind}:b\n")
        assert doc.binds[0].source.kind.value == kind
        assert doc.binds[0].target.kind.value == kind


def test_connect_and_map_keywords_fail():
    with pytest.raises(TofParseError) as exc:
        parse_tapeout("tapeout 1\nip dma\n\nconnect bus:a -> bus:b\n")
    assert "unknown statement" in str(exc.value)
    with pytest.raises(TofParseError) as exc:
        parse_tapeout("tapeout 1\nip dma\n\nmap protocol:axi4_lite AWVALID -> port:awvalid_i\n")
    assert "unknown statement" in str(exc.value)


def test_soc_new_facts_roundtrip():
    soc = SocSnapshot(
        protocols=[Protocol(name="apb", source=_prov())],
        filesets=[FileSet(name="fw", view="firmware", language="c", source=_prov())],
        files=[FileRef(path="fw/dma_regs.h", fileset="fw", source=_prov())],
        extensions=[TypedExtension(vendor="soc", key="chip", value="top", source=_prov())],
    )
    doc = parse_tapeout(emit_soc(soc, name="chip"))
    assert doc.soc.protocols[0].name == "apb"
    assert doc.soc.filesets[0].language == "c"
    assert doc.soc.files[0].path == "fw/dma_regs.h"
    assert doc.soc.extensions[0].value == "top"
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1


def test_new_statements_unknown_keyword_still_fails():
    with pytest.raises(TofParseError) as exc:
        parse_tapeout("tapeout 1\nip dma\n\ngenerator foo\n")
    assert "unknown statement" in str(exc.value)
