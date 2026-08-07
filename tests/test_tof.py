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
    ConnectionStyle,
    Field,
    FirmwareDefine,
    Interrupt,
    InterruptMapping,
    IpInstance,
    IpSnapshot,
    ModuleInstantiation,
    Parameter,
    Port,
    PortConnection,
    PortDirection,
    Register,
    Reset,
    ResetPolarity,
    SocSnapshot,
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
    assert len(doc.ip.registers) == 5
    assert len(doc.findings) == 5
    assert len(doc.binds) == 3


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
