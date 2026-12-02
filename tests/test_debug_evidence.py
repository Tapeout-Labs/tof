"""Simulation-debug evidence statements: runs, designs, drivers, traces, negative causality, divergence, X
classification, memory provenance, SDF timing, mapping binds, temporal queries, and measurements.

Expected values are literals written here (hand-checked against the example files and the public sources they cite),
never recomputed by the code under test. Every negative case names the message and the line it must fail on.
"""

import re
from pathlib import Path

import pytest

from tof import (
    MISSING,
    DriverFact,
    DriverInput,
    FailSnapshot,
    RunFact,
    TapeoutDocument,
    TofParseError,
    emit_document,
    parse_tapeout,
    validate_document,
)

EXAMPLES = Path(__file__).parent.parent / "examples"
SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64

# Lines 1-5. Every negative body below starts on line 6.
HDR = (
    "tapeout 1\nfail t.a\n\n"
    f"run ra capture a.vcd sha256 {SHA_A} format vcd timescale 1ps window 0-1000\n"
    f"run rb capture b.vcd sha256 {SHA_B} format vcd timescale 1ps window 0-1000\n"
)


def parse_body(body: str):
    return parse_tapeout(HDR + body + "\n")


def roundtrip_body(body: str):
    """The body is already canonical: emit must reproduce it byte for byte and re-parse to an equal model."""
    doc = parse_body(body)
    text = emit_document(doc)
    assert text == HDR + "\n" + body + "\n"
    assert parse_tapeout(text) == doc
    return doc


# --------------------------------------------------------------------------- golden examples

AXIS_CANONICAL = """\
tapeout 1
fail axis_fifo.frame_pause revision 7823b916bfd2 stage sim

design d-broken view rtl top axis_fifo artifact rtl/axis_fifo.v sha256 7d1ea178349654c92f2ac4823620004abe067b37f9fbd09fcff97fe00db6e19c
design d-fixed view rtl top axis_fifo artifact rtl/axis_fifo.v sha256 cb7d05672272356af90f5217400ce868b299ddcc4d837a2394fb7d5155400dc9

run r-broken capture broken.vcd sha256 0000000000000000000000000000000000000000000000000000000000000001 format vcd timescale 1ps window 0-150000 scope tb design d-broken
run r-fixed capture fixed.vcd sha256 0000000000000000000000000000000000000000000000000000000000000002 format vcd timescale 1ps window 0-150000 scope tb design d-fixed

claim c-owner subject tb.dut.pause.pause_reg predicate drops_tvalid_before_handshake value true validity supported revision 7823b916bfd2 evidence dv-tvalid evidence drv-507 evidence drv-529

diverge dv-tvalid a r-broken b r-fixed align tick signal tb.dut.m_axis_tvalid tick 65000 a_value 0 b_value 1 result differs window 0-150000 a_bounds 0-150000 b_bounds 0-150000 signal_count 1

driver drv-507 run r-broken signal tb.dut.m_axis_tvalid tick 65000 phase at kind assign value 0 check ok parent dv-tvalid @ rtl/axis_fifo.v:507
  input tb.dut.m_axis_tvalid_out role data value 1 tick 65000 phase at
  input tb.dut.pause.pause_reg role enable value 1 tick 65000 phase at
driver drv-529 run r-broken signal tb.dut.pause.pause_reg tick 65000 phase at kind always_ff value 1 check ok clock tb.dut.clk edge posedge dropped 3 parent drv-507 @ rtl/axis_fifo.v:529
  input tb.dut.pause_req role data value 1 tick 65000 phase pre
  input tb.dut.m_axis_tvalid role enable value 1 tick 65000 phase pre
  input tb.dut.m_axis_tready role enable value 0 tick 65000 phase pre
  input tb.dut.pause.pause_frame_reg role enable value 0 tick 65000 phase pre
  guard 0 text "FRAME_PAUSE && !(m_axis_tvalid && m_axis_tready) && !pause_frame_reg" truth true
"""

XCLASS_CANONICAL = """\
tapeout 1
fail prim_fifo_sync.x_rdata revision b16f2be75d2f stage sim tool icarus

design d-fifo view rtl top prim_fifo_sync artifact prim_fifo_sync.sv sha256 2655befe56a70ee672c2f1259a82ef2beb2adf429ed0405bcf26bea7c4de3630 define Width=16

run r-x capture x.vcd sha256 00000000000000000000000000000000000000000000000000000000000000aa format vcd timescale 1ps window 0-80000 scope tb simulator icarus version 13.0 design d-fifo

claim c-x0 subject tb.u_fifo.gen_normal_fifo.rdata_int[0] predicate x_is_real value true validity supported revision b16f2be75d2f evidence xc-bit0
claim c-x3 subject tb.u_fifo.gen_normal_fifo.rdata_int[3] predicate x_is_real value true validity refuted revision b16f2be75d2f evidence xc-bit3
claim c-x7 subject tb.u_fifo.gen_normal_fifo.rdata_int[7] predicate x_is_real value true validity inconclusive revision b16f2be75d2f evidence xc-bit7

driver drv-196 run r-x signal tb.u_fifo.gen_normal_fifo.rdata_int slice [15:0] tick 40000 phase at kind assign value 00000000x000x00x check ok @ prim_fifo_sync.sv:196
  input tb.u_fifo.gen_normal_fifo.fifo_empty role select value x tick 40000 phase at
  input tb.u_fifo.wdata_i slice [15:0] role data value 00000000x0001001 tick 40000 phase at
  input tb.u_fifo.gen_normal_fifo.storage_rdata slice [15:0] role data value 00000000x000100x tick 40000 phase at

xclass xc-bit0 run r-x signal tb.u_fifo.gen_normal_fifo.rdata_int slice [15:0] bit 0 tick 40000 phase at class real_x cuts 1 nodes 3 vars 2 seed 1 limits conflicts=100000
  witness 1 yields 0 assign tb.u_fifo.gen_normal_fifo.storage[0][0]=0,tb.u_fifo.gen_normal_fifo.fifo_empty=0
  witness 2 yields 1 assign tb.u_fifo.gen_normal_fifo.storage[0][0]=1,tb.u_fifo.gen_normal_fifo.fifo_empty=0
xclass xc-bit3 run r-x signal tb.u_fifo.gen_normal_fifo.rdata_int slice [15:0] bit 3 tick 40000 phase at class false_x_pessimism proven 1 cuts 1 nodes 3 vars 1
xclass xc-bit7 run r-x signal tb.u_fifo.gen_normal_fifo.rdata_int slice [15:0] bit 7 tick 40000 phase at class unknown cuts 4 nodes 812 vars 640 limits conflicts=100000 status partial reason conflict_limit
"""

MEM_CANONICAL = """\
tapeout 1
fail picorv32.mem_readback revision a473fc8fca39 stage sim tool icarus

design d-tb view rtl top testbench artifact testbench.v sha256 eb32235dabffc2e2c4f6bb631066d96048a0bf80dc0cb57186fd1f7e9e572be4 artifact picorv32.v sha256 0836050971b3c6cdd28ac3b1e5719a67fb645161912bef1e472e63995ceb0622

run r-mem capture mem.vcd sha256 00000000000000000000000000000000000000000000000000000000000000bb format vcd timescale 1ps window 0-2000000 scope testbench simulator icarus version 13.0 design d-tb

memread mr-1 run r-mem signal testbench.top.mem.mem_axi_rdata tick 1235000 phase at accept 1225000 address 0x00010004 latency 1 recorded 00010010000000001010101111001101 rebuilt xxxxxxxx000000001010101111001101 check unchecked status partial reason lane_3_ambiguous @ testbench.v:387

memwrite mw-l0 read mr-1 run r-mem lane 0 state written port axi_w edge_tick 1205000 address 0x00010004 data 11001101 alias no @ testbench.v:400
memwrite mw-l1 read mr-1 run r-mem lane 1 state written port axi_w edge_tick 1205000 address 0x00010004 data 10101011 alias no @ testbench.v:401
memwrite mw-l2 read mr-1 run r-mem lane 2 state unwritten
memwrite mw-l3a read mr-1 run r-mem lane 3 state ambiguous port axi_w edge_tick 1185000 address 0x00010004 data 00010010 status partial reason wstrb_not_captured @ testbench.v:403
memwrite mw-l3b read mr-1 run r-mem lane 3 state ambiguous port axi_w edge_tick 1195000 address 0x00010004 data 00110100 status partial reason wstrb_not_captured @ testbench.v:403
"""

_SDF = "sdf core.sdf sha256 00000000000000000000000000000000000000000000000000000000000000c4"
SDF_CANONICAL = f"""\
tapeout 1
fail core.gls_hold revision "gls-r1" stage sim tool icarus

design d-gls view netlist top core artifact core.nl.v sha256 00000000000000000000000000000000000000000000000000000000000000c1 celllib sky130_fd_sc_hd.v sha256 00000000000000000000000000000000000000000000000000000000000000c2

run r-gls capture gls.vcd sha256 00000000000000000000000000000000000000000000000000000000000000c3 format vcd timescale 1ps window 0-500000 scope tb design d-gls

claim c-hold subject tb.dut._1234_ predicate hold_met value false validity refuted revision "gls-r1" evidence sc-hold

sdfcheck sc-setup run r-gls check setup instance tb.dut._1234_ pin D ref_pin CLK ref_tick 100000 data_tick 99610 separation 0.39 limit 0.12 slack 0.27 unit ns corner typ {_SDF} result pass
sdfcheck sc-hold run r-gls check hold instance tb.dut._1234_ pin D ref_pin CLK ref_tick 200000 data_tick 200010 separation 0.01 limit 0.05 slack -0.04 unit ns corner typ {_SDF} result violation
sdfcheck sc-width run r-gls check width instance tb.dut._1234_ pin CLK ref_tick 300000 data_tick 302500 limit 0.4 unit ns corner typ {_SDF} result unchecked reason no_width_check_in_sdf

sdfarc sa-nand run r-gls instance tb.dut._0567_ from A to Y edge posedge in_tick 100000 out_tick 100087 delay 0.087 observed 0.087 unit ns corner typ {_SDF} result ok
sdfarc sa-nand-b run r-gls instance tb.dut._0567_ from B to Y in_tick 150000 delay 0.091 unit ns corner typ {_SDF} result unchecked reason output_glitch_filtered
"""

_D = "0" * 63
ANALOG_CANONICAL = f"""\
tapeout 1
ip sar_adc revision "adc-r3" top sar_adc

module sar_adc ports 0 registers 0 interrupts 0
measure op-m1-tt kind analog.op subject xcmp.xm1 corner tt region saturation id_a 2.1e-05 vgs_v 0.62 vds_v 0.41 vth_v 0.47 vdsat_v 0.15 gm_siemens 0.00031 headroom ok artifact cmp_tt.raw sha256 {_D}0d1
measure op-m1-ss kind analog.op subject xcmp.xm1 corner ss region triode id_a 1.4e-05 vgs_v 0.62 vds_v 0.12 vth_v 0.55 headroom low artifact cmp_ss.raw sha256 {_D}0d2
measure shift-vth kind analog.shift subject xcmp.xm1 param vth from tt to ss delta 0.08 unit V
measure edge-17 kind ms.edge subject xcmp event latch_rise t_s 1.25e-07 diff_v 0.0004 kickback_v 0.0021 settling_error_v 0.0009 meta_lo_s 1.248e-07 meta_hi_s 1.2502e-07 censored settling_error_v codes dac=1011,trim=01 status partial reason sim_window_ended
measure drc-1 kind layout.drc_cluster subject sar_adc_dac rules m1.1,m1.2 bbox_um 12.4,3.1,15.9,4.8 markers 7 artifact sar_adc.drc.rpt sha256 {_D}0d3
measure sta-1 kind sta.path subject sar_logic corner ss endpoint u_sar.code_q[3]/D startpoint u_sar.state_q[1]/CLK slack_s -1.2e-11 cell_delay_s 3.1e-10 net_delay_s 1.4e-10 artifact sta_ss.rpt sha256 {_D}0d4 @ sar_logic.v:88
measure lvs-1 kind lvs.mismatch subject vcm_buf type net layout net_17 schematic vcm artifact sar_adc.lvs.rpt sha256 {_D}0d5
measure pex-1 kind pex.attribution subject vcm cap_f 2.3e-14 res_ohm 41.5 share 0.62 layer met1 coupled_to clk_s artifact sar_adc.spef sha256 {_D}0d6
""".replace(f"{_D}0d", "0" * 62 + "d")


@pytest.mark.parametrize(
    "name, canonical",
    [
        ("axis_fifo_pause", AXIS_CANONICAL),
        ("prim_fifo_xclass", XCLASS_CANONICAL),
        ("picorv32_mem_provenance", MEM_CANONICAL),
        ("sky130_sdf_timing", SDF_CANONICAL),
        ("sky130_analog_layout", ANALOG_CANONICAL),
    ],
)
def test_example_canonical_form_is_the_literal(name, canonical):
    doc = parse_tapeout((EXAMPLES / f"{name}.tapeout").read_text())
    assert emit_document(doc) == canonical
    again = parse_tapeout(canonical)
    assert again == doc
    assert emit_document(again) == canonical


def test_axis_example_facts():
    doc = parse_tapeout(AXIS_CANONICAL)
    assert [r.run_id for r in doc.runs] == ["r-broken", "r-fixed"]
    assert doc.runs[0].timescale == "1ps"
    assert doc.runs[0].window == (0, 150000)
    assert doc.runs[0].design == "d-broken"
    assert doc.designs[0].artifacts[0].sha256 == "7d1ea178349654c92f2ac4823620004abe067b37f9fbd09fcff97fe00db6e19c"
    div = doc.divergences[0]
    assert (div.a, div.b, div.align, div.signal, div.tick) == (
        "r-broken",
        "r-fixed",
        "tick",
        "tb.dut.m_axis_tvalid",
        65000,
    )
    assert (div.a_value, div.b_value, div.result, div.window, div.signal_count) == ("0", "1", "differs", (0, 150000), 1)
    d507, d529 = doc.drivers
    assert (d507.kind, d507.value, d507.check, d507.parent, str(d507.source)) == (
        "assign",
        "0",
        "ok",
        "dv-tvalid",
        "rtl/axis_fifo.v:507",
    )
    assert [(i.signal, i.value, i.phase) for i in d507.inputs] == [
        ("tb.dut.m_axis_tvalid_out", "1", "at"),
        ("tb.dut.pause.pause_reg", "1", "at"),
    ]
    assert (d529.kind, d529.clock, d529.edge, d529.dropped, d529.parent) == (
        "always_ff",
        "tb.dut.clk",
        "posedge",
        3,
        "drv-507",
    )
    assert [(i.signal, i.value, i.tick, i.phase) for i in d529.inputs] == [
        ("tb.dut.pause_req", "1", 65000, "pre"),
        ("tb.dut.m_axis_tvalid", "1", 65000, "pre"),
        ("tb.dut.m_axis_tready", "0", 65000, "pre"),
        ("tb.dut.pause.pause_frame_reg", "0", 65000, "pre"),
    ]
    assert [(g.index, g.text, g.truth) for g in d529.guards] == [
        (0, "FRAME_PAUSE && !(m_axis_tvalid && m_axis_tready) && !pause_frame_reg", "true"),
    ]
    assert doc.claims[0].evidence_ids == ["dv-tvalid", "drv-507", "drv-529"]


def test_memory_example_lanes():
    doc = parse_tapeout(MEM_CANONICAL)
    read = doc.memreads[0]
    assert (read.address, read.accept, read.latency, read.check) == (0x00010004, 1225000, 1, "unchecked")
    assert [(w.lane, w.state, w.data) for w in doc.memwrites] == [
        (0, "written", "11001101"),
        (1, "written", "10101011"),
        (2, "unwritten", None),
        (3, "ambiguous", "00010010"),
        (3, "ambiguous", "00110100"),
    ]


# --------------------------------------------------------------------------- per-statement literal round trips


def test_run_and_design_full_roundtrip():
    body = (
        f"design d1 view netlist top core artifact core.v sha256 {SHA_A} define SYNTH define WIDTH=8 incdir rtl/inc "
        f"celllib cells.v sha256 {SHA_B}\n\n"
        f'run rc capture "my run.fst" sha256 {SHA_C} format fst timescale 10ns window 5-900 scope tb.dut '
        "simulator verilator version 5.050 seed 7 design d1"
    )
    doc = parse_body(body)
    design = doc.designs[0]
    assert (design.view, design.top, design.defines, design.incdirs) == (
        "netlist",
        "core",
        ["SYNTH", "WIDTH=8"],
        ["rtl/inc"],
    )
    assert design.celllibs[0].path == "cells.v"
    run = doc.runs[2]
    assert (run.capture.path, run.format, run.timescale, run.window) == ("my run.fst", "fst", "10ns", (5, 900))
    assert (run.scope, run.simulator, run.version, run.seed, run.design) == ("tb.dut", "verilator", "5.050", "7", "d1")
    text = emit_document(doc)
    assert (
        f'run rc capture "my run.fst" sha256 {SHA_C} format fst timescale 10ns window 5-900 scope tb.dut '
        "simulator verilator version 5.050 seed 7 design d1\n" in text
    )
    assert parse_tapeout(text) == doc


GATE_DRIVER = (
    "trace t1 run ra root tb.dut.q tick 100 phase at boundary decision stop primary_input\n"
    "driver g1 run ra signal tb.dut.u_ff.Q tick 100 phase at kind cell value 1 check mismatch computed 0 clock tb.clk "
    'edge posedge branch "if (en)" dropped 2 cell tb.dut.u_ff celltype sky130_fd_sc_hd__dfxtp_1 function "IQ <= D" '
    "parent t1 status ok end_line 12 @ net.v:10\n"
    "  input tb.dut.u_ff.D role data value 0 tick 100 phase pre\n"
    "  input tb.dut.en slice [1:1] role enable value x tick 100 phase pre @ net.v:4\n"
    '  guard 0 text "en" truth unknown @ net.v:11'
)


def test_gate_level_driver_with_trace_parent_roundtrip():
    doc = parse_body(GATE_DRIVER)
    drv = doc.drivers[0]
    assert (drv.kind, drv.value, drv.check, drv.computed) == ("cell", "1", "mismatch", "0")
    assert (drv.cell, drv.celltype, drv.function, drv.branch) == (
        "tb.dut.u_ff",
        "sky130_fd_sc_hd__dfxtp_1",
        "IQ <= D",
        "if (en)",
    )
    assert (drv.parent, drv.status, drv.end_line, drv.source.line) == ("t1", "ok", 12, 10)
    assert drv.inputs[1].bit_slice == (1, 1)
    assert str(drv.inputs[1].source) == "net.v:4"
    assert (drv.guards[0].truth, str(drv.guards[0].source)) == ("unknown", "net.v:11")
    assert emit_document(doc) == HDR + "\n" + GATE_DRIVER.replace("\ndriver", "\n\ndriver") + "\n"
    assert parse_tapeout(emit_document(doc)) == doc


def test_trace_with_candidates_and_truncation_roundtrip():
    body = (
        "trace t1 run ra root tb.q slice [7:0] tick 100 phase at boundary mem stop budget collapsed 2 budget 8 "
        "status partial reason hop_budget truncated 3\n"
        "  candidate tb.a tick 90 phase at\n"
        "  candidate tb.b slice [3:0] tick 100 phase pre"
    )
    doc = roundtrip_body(body)
    tr = doc.traces[0]
    assert (tr.boundary, tr.stop, tr.collapsed, tr.budget, tr.truncated) == ("mem", "budget", 2, 8, 3)
    assert [(c.signal, c.bit_slice, c.tick, c.phase) for c in tr.candidates] == [
        ("tb.a", None, 90, "at"),
        ("tb.b", (3, 0), 100, "pre"),
    ]


NOLOAD_OK = (
    "evidence e-site provenance deterministic_observation cite fifo.v:529\n\n"
    "noload n1 run ra signal tb.q site e-site edge_tick 500 clock tb.clk edge posedge failed 1 passed 1 unknown 0 "
    "total 2 distance 1 blocking 1\n"
    '  guard 0 text "FRAME_PAUSE" truth true @ fifo.v:519\n'
    '  guard 1 text "!pause_frame_reg" truth false @ fifo.v:528'
)


def test_noload_roundtrip_and_counts():
    doc = roundtrip_body(NOLOAD_OK)
    n = doc.noloads[0]
    assert (n.site, n.edge_tick, n.failed, n.passed, n.unknown, n.total, n.distance, n.blocking) == (
        "e-site",
        500,
        1,
        1,
        0,
        2,
        1,
        1,
    )
    assert [(g.index, g.truth) for g in n.guards] == [(0, "true"), (1, "false")]


def test_noload_unknown_guard_has_no_distance_and_truncated_rows_are_a_prefix():
    body = (
        "evidence e-site provenance deterministic_observation cite fifo.v:529\n\n"
        "noload n1 run ra signal tb.q site e-site edge_tick 500 failed 1 passed 0 unknown 2 total 3 "
        "status partial reason guard_budget truncated 3\n"
        '  guard 0 text "a" truth unknown\n'
        '  guard 4 text "b" truth false'
    )
    doc = roundtrip_body(body)
    assert doc.noloads[0].distance is None


def test_diverge_handshake_roundtrip_with_only_rows():
    body = (
        "diverge v1 a ra b rb align handshake signal tb.m_data slice [7:0] a_tick 120 b_tick 180 transfer 2 "
        "a_events 5 b_events 4 a_value 00001111 b_value missing result differs a_bounds 0-1000 b_bounds 0-1000 "
        "signal_count 12\n"
        "  only a tb.dbg_a\n"
        "  only b tb.dbg_b"
    )
    doc = roundtrip_body(body)
    d = doc.divergences[0]
    assert (d.align, d.a_tick, d.b_tick, d.transfer, d.a_events, d.b_events) == ("handshake", 120, 180, 2, 5, 4)
    assert (d.a_value, d.b_value) == ("00001111", MISSING)
    assert [(o.side, o.signal) for o in d.only] == [("a", "tb.dbg_a"), ("b", "tb.dbg_b")]


def test_diverge_identical_with_full_coverage():
    body = (
        "diverge v1 a ra b rb align tick result identical window 0-1000 a_bounds 0-1000 b_bounds 0-1000 signal_count 40"
    )
    doc = roundtrip_body(body)
    assert doc.divergences[0].result == "identical"
    assert doc.divergences[0].signal is None


def test_xclass_real_x_with_witnesses_roundtrip():
    body = (
        "xclass x1 run ra signal tb.q slice [7:0] bit 3 tick 10 phase pre class real_x cuts 2 nodes 9 vars 4 seed 3 "
        "limits conflicts=1000,seconds=5\n"
        "  witness 1 yields 0 assign tb.m[0]=0,tb.sel=1\n"
        "  witness 2 yields 1 assign tb.m[0]=1,tb.sel=1"
    )
    doc = roundtrip_body(body)
    x = doc.xclasses[0]
    assert (x.x_class, x.bit, x.phase, x.limits) == ("real_x", 3, "pre", [("conflicts", "1000"), ("seconds", "5")])
    assert [(w.ordinal, w.yields, w.assign) for w in x.witnesses] == [
        (1, "0", [("tb.m[0]", "0"), ("tb.sel", "1")]),
        (2, "1", [("tb.m[0]", "1"), ("tb.sel", "1")]),
    ]


def test_memread_ok_and_rdw_roundtrip():
    body = (
        "memread m1 run ra signal mem.q tick 20 phase at accept 10 address 0x00000010 latency 1 rdw old recorded 1010 "
        "rebuilt 1010 check ok\n\n"
        "memwrite w1 read m1 run ra lane 0 state written port p0 edge_tick 10 address 0x00000010 data 1010 alias yes"
    )
    doc = roundtrip_body(body)
    assert (doc.memreads[0].rdw, doc.memreads[0].address) == ("old", 16)
    assert (doc.memwrites[0].edge_tick, doc.memwrites[0].alias) == (10, "yes")


def test_memread_hex_address_is_canonicalised():
    doc = parse_body(
        "memread m1 run ra signal mem.q tick 20 phase at accept 10 address 0x10 latency 1 recorded 1 rebuilt 1 check ok"
    )
    assert " address 0x00000010 " in emit_document(doc)


def test_sdf_rows_use_exact_decimal_arithmetic():
    # 0.1 + 0.2 is not 0.3 in binary floating point; the slack rule must be exact.
    body = (
        f"sdfcheck s1 run ra check setup instance u1 pin D ref_pin CLK ref_tick 100 data_tick 60 separation 0.3 "
        f"limit 0.1 slack 0.2 unit ns corner max sdf a.sdf sha256 {SHA_C} result pass\n"
        f"sdfcheck s2 run ra check removal instance u1 pin RN ref_pin CLK ref_tick 100 data_tick 99 separation 0.001 "
        f"limit -0.005 slack 0.006 unit ns corner min sdf a.sdf sha256 {SHA_C} result pass\n"
        f"sdfarc a1 run ra instance u2 from A to Y in_tick 100 out_tick 187 delay 0.087 observed 0.0870 unit ns "
        f"corner typ sdf a.sdf sha256 {SHA_C} result ok"
    )
    doc = roundtrip_body(body.replace("\nsdfarc", "\n\nsdfarc"))
    assert [s.slack for s in doc.sdfchecks] == ["0.2", "0.006"]
    assert doc.sdfarcs[0].observed == "0.0870"


def test_query_rows_roundtrip():
    body = (
        'query q1 run ra expr "req |-> ##[1:3] ack" window 0-100 clock tb.clk edge posedge uncertain no\n'
        "  match 10 value 1\n"
        "  match 40 value x\n"
        "  violation start 50 deadline 80\n"
        "  pending start 95 deadline 130\n"
        'query q2 run ra expr "state" window 0-100 count 7\n'
        "  transition IDLE BUSY first 12 count 3\n"
        "  transition BUSY IDLE first 30 count 3"
    )
    doc = roundtrip_body(body)
    q1, q2 = doc.queries
    assert [(m.tick, m.value) for m in q1.matches] == [(10, "1"), (40, "x")]
    assert [(o.start, o.deadline) for o in q1.violations] == [(50, 80)]
    assert [(o.start, o.deadline) for o in q1.pending] == [(95, 130)]
    assert (q1.uncertain, q2.count) == ("no", 7)
    assert [(t.from_state, t.to_state, t.first, t.count) for t in q2.transitions] == [
        ("IDLE", "BUSY", 12, 3),
        ("BUSY", "IDLE", 30, 3),
    ]


def test_measure_extension_kind_keeps_unknown_keys_and_quotes_only_what_must_be():
    body = 'measure m1 kind x.acme.eye subject lane0 run ra eye_height_v 0.21 note "two words" tag a-b'
    doc = roundtrip_body(body)
    assert doc.measures[0].values == [("eye_height_v", "0.21"), ("note", "two words"), ("tag", "a-b")]


def test_mapping_bind_with_ambiguous_candidates_roundtrip():
    body = (
        "evidence e-fp provenance derived_analysis cite wave tb.q time 0-1000 run ra\n\n"
        "bind rtl:core.q -> gate:core.q_reg relation heuristically_matches confidence 0.8 proposed producer mapper "
        "method fingerprint run ra observed 0-1000 evidence e-fp\n"
        "  ambiguous gate:core.q_reg_dup confidence 0.15\n"
        "  ambiguous gate:core.q_reg_1"
    )
    doc = parse_body(body)
    bind = doc.binds[0]
    assert (bind.method, bind.run, bind.observed, bind.confidence) == ("fingerprint", "ra", (0, 1000), 0.8)
    assert [(str(c.target), c.confidence) for c in bind.ambiguous] == [
        ("gate:core.q_reg_dup", 0.15),
        ("gate:core.q_reg_1", None),
    ]
    text = emit_document(doc)
    expected_bind = body.split("\n\n")[1]
    assert expected_bind + "\n" in text
    assert "evidence e-fp provenance derived_analysis cite wave tb.q time 0-1000 run ra\n" in text
    assert parse_tapeout(text) == doc


def test_wave_and_evidence_carry_run_and_phase():
    body = (
        "wave tb.q time 65000 value 1 run ra phase pre\n"
        "evidence e1 provenance deterministic_observation cite wave tb.q time 65000 phase pre run ra parent e2\n"
        "evidence e2 provenance deterministic_observation cite a.sv:3"
    )
    doc = parse_body(body)
    wave = doc.fail.waves[0]
    assert (wave.run, wave.phase) == ("ra", "pre")
    ev = doc.evidence[0]
    assert (ev.wave_phase, ev.run, ev.cite) == ("pre", "ra", "wave tb.q time 65000 phase pre")
    text = emit_document(doc)
    assert "wave tb.q time 65000 value 1 run ra phase pre\n" in text
    assert "cite wave tb.q time 65000 phase pre run ra parent e2\n" in text
    assert parse_tapeout(text) == doc


def test_omitted_run_satisfies_a_run_reference():
    doc = parse_body(
        "omitted run:r-farm reason policy classification restricted\ndriver d1 run r-farm signal q tick 1 phase at kind const value 0 check ok"
    )
    assert doc.drivers[0].run == "r-farm"


def test_debug_statements_on_ip_documents():
    text = (
        "tapeout 1\nip blk\n\n"
        f"design d1 view rtl top blk artifact blk.v sha256 {SHA_A}\n"
        f"run r1 capture a.vcd sha256 {SHA_A} format ghw timescale 1fs design d1\n"
        "measure m1 kind sta.path subject blk run r1 endpoint q/D slack_s 1e-12\n"
    )
    doc = parse_tapeout(text)
    assert (doc.runs[0].format, doc.measures[0].run) == ("ghw", "r1")


def test_programmatic_rows_emit_and_validate():
    doc = TapeoutDocument(
        subject_kind="fail",
        subject_name="t.a",
        fail=FailSnapshot(test="t.a"),
        runs=[RunFact(run_id="r1", capture={"path": "a.vcd", "sha256": SHA_A}, format="vcd", timescale="1ns")],
        drivers=[
            DriverFact(
                driver_id="d1", run="r1", signal="q", tick=5, phase="at", kind="primary_input", value="z", check="ok"
            )
        ],
    )
    assert emit_document(doc) == (
        f"tapeout 1\nfail t.a\n\nrun r1 capture a.vcd sha256 {SHA_A} format vcd timescale 1ns\n\n"
        "driver d1 run r1 signal q tick 5 phase at kind primary_input value z check ok\n"
    )
    assert validate_document(doc) == doc
    dangling = doc.model_copy(update={"drivers": [doc.drivers[0].model_copy(update={"run": "r9"})]})
    with pytest.raises(TofParseError, match="driver d1 run references run id 'r9'") as exc:
        validate_document(dangling)
    assert exc.value.line_no == 6


def test_models_reject_invalid_rows_without_the_parser():
    with pytest.raises(ValueError, match="computed value is required when check=mismatch"):
        DriverFact(driver_id="d", run="r", signal="q", tick=1, phase="at", kind="const", value="0", check="mismatch")
    with pytest.raises(ValueError, match="is 3 bits but slice"):
        DriverInput(signal="a", bit_slice=(1, 0), role="data", value="010", tick=1, phase="at")


# --------------------------------------------------------------------------- negative cases: message and line

DRV = "driver d1 run ra signal top.q slice [3:0] tick 100 phase at kind always_ff value 0101 check ok clock top.clk edge posedge @ rtl.sv:10"
INP = "  input top.d slice [3:0] role data value 0101 tick 100 phase pre"
CONST = "driver d1 run ra signal q tick 1 phase at kind const value 0 check ok"
TRACE = "trace t1 run ra root q tick 100 phase at boundary decision stop budget"
SITE = "evidence e1 provenance deterministic_observation cite a.sv:1"
NOLOAD = "noload n1 run ra signal q site e1 edge_tick 5 failed 1 passed 1 unknown 0 total 2 distance 1 blocking 0"
G0F = '  guard 0 text "a" truth false'
G1T = '  guard 1 text "b" truth true'
DIV = "diverge v1 a ra b rb align tick signal q tick 50 a_value 0 b_value 1 result differs window 0-1000 a_bounds 0-1000 b_bounds 0-1000 signal_count 1"
HS = (
    "diverge v1 a ra b rb align handshake signal q a_tick 50 b_tick 60 transfer 2 a_events 5 b_events 5 "
    "a_value 0 b_value 1 result differs a_bounds 0-1000 b_bounds 0-1000 signal_count 1"
)
IDENT = "diverge v1 a ra b rb align tick result identical window 0-1000 a_bounds 0-1000 b_bounds 0-1000 signal_count 2"
XC = "xclass x1 run ra signal q slice [7:0] bit 3 tick 10 phase at class false_x_pessimism proven 1"
XR = "xclass x1 run ra signal q bit 0 tick 10 phase at class real_x"
W1 = "  witness 1 yields 0 assign a=0"
W2 = "  witness 2 yields 1 assign a=1"
MR = "memread m1 run ra signal mem.q tick 20 phase at accept 10 address 0x10 latency 1 recorded 1010 rebuilt 1010 check ok"
MW = "memwrite w1 read m1 run ra lane 0 state written port p edge_tick 10 address 0x10 data 1010"
SC = (
    "sdfcheck s1 run ra check setup instance u1 pin D ref_pin CLK ref_tick 100 data_tick 60 separation 0.04 "
    f"limit 0.01 slack 0.03 unit ns corner typ sdf a.sdf sha256 {SHA_C} result pass"
)
SA = (
    "sdfarc a1 run ra instance u2 from A to Y edge posedge in_tick 100 out_tick 187 delay 0.087 observed 0.087 "
    f"unit ns corner typ sdf a.sdf sha256 {SHA_C} result ok"
)
Q = 'query q1 run ra expr "req |-> ack" window 0-100 clock top.clk edge posedge'
SHIFT = "measure m1 kind analog.shift subject s param vth from tt to ss delta 0.1 unit V"
MAP = "bind rtl:a -> gate:b relation heuristically_matches proposed method name"


def r(s: str, old: str, new: str) -> str:
    assert old in s, old
    return s.replace(old, new, 1)


NEGATIVE = [
    # ---- id resolution (every ref kind) and kind checking
    (
        "run-unresolved",
        r(CONST, "run ra", "run rz"),
        "driver d1 run references run id 'rz' that is neither declared nor listed as omitted",
        6,
    ),
    (
        "run-wrong-kind",
        SITE + "\n" + r(CONST, "run ra", "run e1"),
        "driver d1 run references run id 'e1' but line 6 declares it as evidence",
        7,
    ),
    (
        "parent-unresolved",
        CONST + " parent dz",
        "driver d1 parent references evidence id 'dz' that is neither declared",
        6,
    ),
    (
        "claim-cites-run",
        "claim c1 subject s predicate p value v validity supported evidence ra",
        "claim c1 references evidence id 'ra' but line 4 declares it as run",
        6,
    ),
    (
        "read-unresolved",
        "memwrite w1 read mz run ra lane 0 state unwritten",
        "memwrite w1 read references memread id 'mz'",
        6,
    ),
    (
        "site-wrong-kind",
        r(NOLOAD, "site e1", "site ra") + "\n" + G0F + "\n" + G1T,
        "noload n1 site references site id 'ra' but line 4 declares it as run",
        6,
    ),
    (
        "design-unresolved",
        f"run rc capture c.vcd sha256 {SHA_C} format vcd timescale 1ps design dz",
        "run rc design references design id 'dz'",
        6,
    ),
    (
        "bind-run-unresolved",
        "bind rtl:a -> gate:b relation exact run rz",
        "bind rtl:a -> gate:b references run id 'rz'",
        6,
    ),
    ("wave-run-unresolved", "wave q time 1 value 0 run rz", "wave q references run id 'rz'", 6),
    (
        "evidence-run-unresolved",
        "evidence e9 provenance deterministic_observation cite wave q time 5 run rz",
        "evidence e9 references run id 'rz'",
        6,
    ),
    ("diverge-b-unresolved", r(DIV, "b rb", "b rz"), "diverge v1 b references run id 'rz'", 6),
    (
        "duplicate-run-id",
        f"run ra capture c.vcd sha256 {SHA_C} format vcd timescale 1ps",
        "duplicate run id 'ra' \\(first declared on line 4\\)",
        6,
    ),
    # ---- driver
    (
        "mismatch-needs-computed",
        r(DRV, "check ok", "check mismatch"),
        "computed value is required when check=mismatch and forbidden otherwise",
        6,
    ),
    (
        "ok-forbids-computed",
        r(DRV, "check ok", "check ok computed 0110"),
        "computed value is required when check=mismatch and forbidden otherwise",
        6,
    ),
    ("mismatch-equal", r(DRV, "check ok", "check mismatch computed 0101"), "requires computed to differ from value", 6),
    ("computed-width", r(DRV, "check ok", "check mismatch computed 01"), "differ in width", 6),
    (
        "missing-not-checkable",
        r(r(DRV, "slice [3:0] ", ""), "value 0101", "value missing"),
        "value missing cannot be checked",
        6,
    ),
    ("value-width", r(DRV, "value 0101", "value 010"), "driver value '010' is 3 bits but slice \\[3:0\\] is 4", 6),
    ("value-four-state", r(DRV, "value 0101", "value 01X1"), "four-state 0/1/x/z", 6),
    (
        "input-width",
        DRV + "\n  input top.d slice [1:0] role data value 010 tick 100 phase pre",
        "input value '010' is 3 bits",
        7,
    ),
    ("source-kind-needs-cite", r(DRV, " @ rtl.sv:10", ""), "kind always_ff requires an @ path:line source cite", 6),
    (
        "cell-needs-cell",
        "driver d1 run ra signal q tick 1 phase at kind cell value 0 check ok",
        "kind cell requires cell",
        6,
    ),
    (
        "assign-forbids-cell",
        "driver d1 run ra signal q tick 1 phase at kind assign value 0 check ok cell u1 @ a.sv:1",
        "kind assign forbids cell",
        6,
    ),
    ("leaf-forbids-inputs", CONST + "\n  input a role data value 0 tick 1 phase at", "kind const forbids inputs", 6),
    ("clock-needs-edge", r(DRV, " edge posedge", ""), "clock and edge are given together", 6),
    (
        "input-later-tick",
        DRV + "\n" + r(INP, "tick 100", "tick 101"),
        "input top.d sampled pre 101 is later than the driven value",
        6,
    ),
    (
        "input-at-after-pre",
        r(DRV, "phase at", "phase pre") + "\n" + r(INP, "phase pre", "phase at"),
        "sampled at 100 is later than the driven value \\(pre 100\\)",
        6,
    ),
    (
        "end-line-before-line",
        r(DRV, " @ rtl.sv:10", " end_line 9 @ rtl.sv:10"),
        "end_line requires an @ path:line cite and must be >= its line",
        6,
    ),
    (
        "guard-order",
        DRV + '\n  guard 1 text "b" truth true\n  guard 0 text "a" truth true',
        "guard indices must be strictly increasing in source order, got \\[1, 0\\]",
        6,
    ),
    ("own-parent", CONST + " parent d1", "driver 'd1' cannot be its own parent", 6),
    (
        "hop-other-run",
        CONST + "\n" + r(r(CONST, "d1", "d2"), "run ra", "run rb") + " parent d1",
        "driver d2 run 'rb' differs from its parent d1 run 'ra'",
        7,
    ),
    (
        "hop-forward-in-time",
        CONST + "\n" + r(r(CONST, "d1", "d2"), "tick 1", "tick 2") + " parent d1",
        "driver d2 sample \\(at 2\\) is later than its parent d1 \\(at 1\\)",
        7,
    ),
    (
        "hop-cycle",
        CONST + " parent d2\n" + r(CONST, "d1", "d2") + " parent d1",
        "driver parent chain loops: d1 -> d2 -> d1",
        6,
    ),
    (
        "tick-outside-run-window",
        r(CONST, "tick 1", "tick 1001"),
        "driver d1 tick 1001 lies outside run ra window 0-1000",
        6,
    ),
    (
        "bounds-outside-run-window",
        r(DIV, "b_bounds 0-1000", "b_bounds 0-2000"),
        "diverge v1 b_bounds 0-2000 lies outside run rb window 0-1000",
        6,
    ),
    (
        "query-window-outside-run",
        r(Q, "window 0-100", "window 0-5000"),
        "query q1 window 0-5000 lies outside run ra window",
        6,
    ),
    (
        "evidence-run-repeated",
        "evidence e9 provenance deterministic_observation cite a.sv:1 run ra run rb",
        "evidence attribute 'run' is repeated",
        6,
    ),
    (
        "hop-after-trace-root",
        TRACE + "\n" + r(CONST, "tick 1", "tick 101") + " parent t1",
        "driver d1 sample \\(at 101\\) is later than its parent t1 \\(at 100\\)",
        7,
    ),
    # ---- trace
    (
        "candidate-later",
        TRACE + "\n  candidate a tick 101 phase at",
        "trace candidate a at 101 is later than the root sample",
        6,
    ),
    ("stop-identifier", r(TRACE, "stop budget", "stop budget-hit"), "expected identifier", 6),
    # ---- noload
    (
        "noload-sum",
        r(NOLOAD, "total 2", "total 3") + "\n" + G0F + "\n" + G1T,
        "failed\\+passed\\+unknown must equal total",
        6,
    ),
    (
        "noload-all-passed",
        r(
            NOLOAD,
            "failed 1 passed 1 unknown 0 total 2 distance 1 blocking 0",
            "failed 0 passed 1 unknown 0 total 1 distance 0",
        )
        + '\n  guard 0 text "a" truth true',
        "every guard passed does not explain a missing load",
        6,
    ),
    (
        "noload-distance-missing",
        r(NOLOAD, " distance 1", "") + "\n" + G0F + "\n" + G1T,
        "distance must equal failed \\(1\\) when unknown=0",
        6,
    ),
    (
        "noload-distance-wrong",
        r(NOLOAD, "distance 1", "distance 2") + "\n" + G0F + "\n" + G1T,
        "distance must equal failed \\(1\\) when unknown=0",
        6,
    ),
    (
        "noload-distance-with-unknown",
        r(NOLOAD, "passed 1 unknown 0", "passed 0 unknown 1") + "\n" + G0F + '\n  guard 1 text "b" truth unknown',
        "distance must be absent when unknown > 0",
        6,
    ),
    (
        "noload-blocking-without-failed",
        r(NOLOAD, "failed 1 passed 1 unknown 0 total 2 distance 1", "failed 0 passed 1 unknown 1 total 2")
        + '\n  guard 0 text "a" truth unknown\n'
        + G1T,
        "blocking guard requires failed >= 1",
        6,
    ),
    (
        "noload-blocking-not-first",
        r(r(NOLOAD, "failed 1 passed 1", "failed 2 passed 0"), "distance 1 blocking 0", "distance 2 blocking 1")
        + "\n"
        + G0F
        + '\n  guard 1 text "b" truth false',
        "blocking 1 is not the first failed guard; guard 0 fails first",
        6,
    ),
    (
        "noload-blocking-not-false",
        r(NOLOAD, "blocking 0", "blocking 1") + "\n" + G0F + "\n" + G1T,
        "blocking 1 must name a listed guard with truth false",
        6,
    ),
    (
        "noload-rows-disagree",
        NOLOAD + "\n" + G0F + '\n  guard 1 text "b" truth false',
        "guard rows with truth false \\(2\\) disagree with the declared count",
        6,
    ),
    (
        "noload-rows-missing",
        NOLOAD + "\n" + G0F,
        "guard rows with truth true \\(0\\) disagree with the declared count",
        6,
    ),
    # ---- diverge
    ("diverge-same-run", r(DIV, "b rb", "b ra"), "a and b must be different runs", 6),
    ("differs-needs-values", r(DIV, " a_value 0 b_value 1", ""), "result differs requires a_value, b_value", 6),
    ("differs-equal-values", r(DIV, "b_value 1", "b_value 0"), "requires a_value != b_value", 6),
    (
        "identical-forbids-tick",
        r(DIV, "result differs", "result identical"),
        "result identical forbids tick, a_value, b_value",
        6,
    ),
    ("partial-needs-reason", r(IDENT, "result identical", "result partial"), "result partial requires reason", 6),
    ("tick-mode-needs-window", r(DIV, " window 0-1000", ""), "align tick requires window", 6),
    ("tick-outside-window", r(DIV, "tick 50", "tick 2000"), "tick 2000 lies outside window 0-1000", 6),
    (
        "window-outside-bounds",
        r(DIV, "a_bounds 0-1000", "a_bounds 0-500"),
        "window 0-1000 lies outside a_bounds 0-500",
        6,
    ),
    ("tick-mode-forbids-a-tick", r(DIV, "tick 50", "tick 50 a_tick 50"), "align tick forbids a_tick", 6),
    ("handshake-forbids-window", r(HS, "a_bounds", "window 0-1000 a_bounds"), "align handshake forbids window", 6),
    ("handshake-needs-events", r(HS, " b_events 5", ""), "align handshake requires b_events", 6),
    (
        "handshake-tick-outside-bounds",
        r(HS, "a_tick 50", "a_tick 2000"),
        "a_tick/b_tick must lie inside a_bounds/b_bounds",
        6,
    ),
    ("handshake-transfer-beyond", r(HS, "transfer 2", "transfer 5"), "transfer 5 is beyond both runs' event counts", 6),
    (
        "identical-only-rows",
        IDENT + "\n  only a q2",
        "identical requires full coverage: signals present in only one run",
        6,
    ),
    (
        "identical-window-short",
        r(IDENT, "window 0-1000", "window 0-900"),
        "identical requires full coverage: window does not equal both capture bounds",
        6,
    ),
    (
        "identical-events-differ",
        "diverge v1 a ra b rb align handshake a_events 5 b_events 4 result identical a_bounds 0-1000 b_bounds 0-1000 signal_count 1",
        "identical requires full coverage: a_events != b_events",
        6,
    ),
    (
        "identical-partial-status",
        IDENT + " status partial reason budget",
        "identical requires full coverage: status partial",
        6,
    ),
    ("signal-count-zero", r(DIV, "signal_count 1", "signal_count 0"), "signal_count must be >= 1", 6),
    # ---- xclass
    ("bit-outside-slice", r(XC, "bit 3", "bit 9"), "bit 9 lies outside slice \\[7:0\\]", 6),
    (
        "fps-needs-proven",
        r(XC, " proven 1", ""),
        "proven value is required for false_x_pessimism and forbidden otherwise",
        6,
    ),
    (
        "proven-only-for-fps",
        r(XR, "class real_x", "class unknown proven 1 reason limit"),
        "proven value is required for false_x_pessimism and forbidden otherwise",
        6,
    ),
    ("real-x-two-witnesses", XR + "\n" + W1, "real_x requires exactly two witnesses", 6),
    (
        "real-x-witnesses-differ",
        XR + "\n" + W1 + "\n" + r(W2, "yields 1", "yields 0"),
        "real_x witnesses must yield different values",
        6,
    ),
    ("unknown-needs-reason", r(XR, "class real_x", "class unknown"), "class unknown requires reason", 6),
    (
        "unknown-forbids-witness",
        r(XR, "class real_x", "class unknown reason limit") + "\n" + W1,
        "class unknown forbids witnesses",
        6,
    ),
    ("witness-binary", XR + "\n  witness 1 yields 0 assign a=x\n" + W2, "xclass witness a must be binary", 7),
    ("witness-ordinal", XR + "\n  witness 3 yields 0 assign a=0", "ordinal must be 1 or 2", 7),
    ("witness-pairs", XR + "\n  witness 1 yields 0 assign a", "expected name=value pairs", 7),
    # ---- memory
    ("accept-after-tick", r(MR, "accept 10", "accept 30"), "accept 30 is after the data tick 20", 6),
    ("read-ok-differs", r(MR, "rebuilt 1010", "rebuilt 1011"), "check ok requires recorded == rebuilt", 6),
    ("read-mismatch-equal", r(MR, "check ok", "check mismatch"), "check mismatch requires recorded != rebuilt", 6),
    ("read-missing-checked", r(MR, "recorded 1010", "recorded missing"), "recorded missing cannot be checked", 6),
    ("read-ok-needs-rebuilt", r(MR, " rebuilt 1010", ""), "check ok requires rebuilt", 6),
    (
        "read-width",
        r(r(MR, "rebuilt 1010", "rebuilt 101"), "check ok", "check mismatch"),
        "recorded and rebuilt differ in width",
        6,
    ),
    (
        "rebuilt-missing",
        r(r(MR, "rebuilt 1010", "rebuilt missing"), "check ok", "check unchecked"),
        "rebuilt cannot be missing",
        6,
    ),
    (
        "written-needs-fields",
        MR + "\n" + "memwrite w1 read m1 run ra lane 0 state written port p",
        "state written requires edge_tick, address, data",
        7,
    ),
    (
        "unwritten-forbids-data",
        MR + "\n" + "memwrite w1 read m1 run ra lane 0 state unwritten data 01",
        "state unwritten forbids data",
        7,
    ),
    (
        "writer-other-run",
        MR + "\n" + r(MW, "run ra", "run rb"),
        "memwrite w1 run 'rb' differs from its read m1 run 'ra'",
        7,
    ),
    (
        "writer-after-accept",
        MR + "\n" + r(MW, "edge_tick 10", "edge_tick 15"),
        "memwrite w1 edge_tick 15 is after its read m1 accept 10",
        7,
    ),
    (
        "lane-repeated",
        MR + "\n" + MW + "\n" + r(MW, "w1", "w2"),
        "repeats lane 0 of read m1; only ambiguous lanes may list several writers",
        8,
    ),
    (
        "lane-repeated-names-offender",
        MR
        + "\n"
        + r(r(MW, "state written port p edge_tick 10 address 0x10 data 1010", "state ambiguous"), "w1", "w0")
        + "\n"
        + r(r(MW, "state written port p edge_tick 10 address 0x10 data 1010", "state ambiguous"), "w1", "w2")
        + "\n"
        + r(MW, "w1", "w3"),
        "repeats lane 0 of read m1",
        9,
    ),
    # ---- SDF
    ("slack-arithmetic", r(SC, "slack 0.03", "slack 0.02"), "slack 0.02 != separation 0.04 - limit 0.01", 6),
    (
        "pass-negative-slack",
        r(SC, "separation 0.04 limit 0.01 slack 0.03", "separation 0.01 limit 0.04 slack -0.03"),
        "result pass contradicts slack -0.03",
        6,
    ),
    (
        "violation-positive-slack",
        r(SC, "result pass", "result violation"),
        "result violation contradicts slack 0.03",
        6,
    ),
    (
        "unchecked-forbids-slack",
        r(SC, "result pass", "result unchecked reason r"),
        "result unchecked forbids separation, slack",
        6,
    ),
    (
        "unchecked-needs-reason",
        r(r(SC, " separation 0.04", ""), " slack 0.03", "").replace("result pass", "result unchecked"),
        "sdfcheck result unchecked requires reason",
        6,
    ),
    (
        "width-forbids-ref-pin",
        r(SC, "check setup", "check width"),
        "ref_pin is required for setup/hold/recovery/removal and forbidden for width",
        6,
    ),
    (
        "setup-needs-ref-pin",
        r(SC, " ref_pin CLK", ""),
        "ref_pin is required for setup/hold/recovery/removal and forbidden for width",
        6,
    ),
    ("decimal-syntax", r(SC, "limit 0.01", "limit .01"), "sdfcheck limit must be a signed decimal", 6),
    ("arc-out-before-in", r(SA, "out_tick 187", "out_tick 50"), "out_tick 50 is before in_tick 100", 6),
    (
        "arc-ok-differs",
        r(SA, "observed 0.087", "observed 0.09"),
        "result ok contradicts observed 0.09 vs delay 0.087",
        6,
    ),
    ("arc-mismatch-equal", r(SA, "result ok", "result mismatch"), "result mismatch contradicts observed 0.087", 6),
    (
        "arc-unchecked-forbids-observed",
        r(SA, "result ok", "result unchecked reason r"),
        "result unchecked forbids out_tick, observed",
        6,
    ),
    # ---- query
    (
        "match-forbids-count",
        r(Q, "edge posedge", "edge posedge count 2") + "\n  match 10 value 1",
        "with match rows forbids count",
        6,
    ),
    (
        "match-outside-window",
        Q + "\n  match 200 value 1",
        "match ticks must be strictly increasing inside window 0-100",
        6,
    ),
    (
        "match-not-increasing",
        Q + "\n  match 20 value 1\n  match 10 value 1",
        "match ticks must be strictly increasing",
        6,
    ),
    (
        "violation-past-window",
        Q + "\n  violation start 90 deadline 110",
        "violation 90-110 must satisfy 0 <= start <= deadline <= 100",
        6,
    ),
    (
        "pending-inside-window",
        Q + "\n  pending start 90 deadline 95",
        "pending 90-95 must start in window and end after 100",
        6,
    ),
    ("query-clock-needs-edge", r(Q, " edge posedge", ""), "clock and edge are given together", 6),
    (
        "transition-count",
        Q + "\n  transition IDLE BUSY first 5 count 0",
        "transition IDLE->BUSY needs first in window and count >= 1",
        6,
    ),
    ("expr-quoted", r(Q, 'expr "req |-> ack"', "expr req"), "expected a quoted string", 6),
    ("match-four-state", Q + "\n  match 10 value 2", "four-state", 7),
    # ---- measure
    ("measure-unknown-kind", "measure m1 kind analog.foo subject s", "unknown measure kind 'analog.foo'", 6),
    ("measure-unknown-key", SHIFT + " gain 2", "measure analog.shift does not define key 'gain'", 6),
    ("measure-missing-key", r(SHIFT, " delta 0.1", ""), "missing required key\\(s\\) delta", 6),
    (
        "measure-corner-required",
        "measure m1 kind analog.op subject m region saturation",
        "measure analog.op requires corner",
        6,
    ),
    (
        "measure-corner-forbidden",
        r(SHIFT, "subject s", "subject s corner tt"),
        "measure analog.shift forbids corner",
        6,
    ),
    (
        "measure-artifact-required",
        "measure m1 kind layout.drc_cluster subject c rules m1.1 bbox_um 0,0,1,1 markers 1",
        "requires an artifact",
        6,
    ),
    (
        "measure-bbox-order",
        f"measure m1 kind layout.drc_cluster subject c rules m1.1 bbox_um 5,0,1,1 markers 1 artifact d.rpt sha256 {SHA_A}",
        "x0 <= x1",
        6,
    ),
    (
        "measure-censored-absent",
        "measure m1 kind ms.edge subject c event e t_s 1e-9 censored diff_v",
        "censored names 'diff_v'",
        6,
    ),
    (
        "measure-meta-pair",
        "measure m1 kind ms.edge subject c event e t_s 1e-9 meta_lo_s 1e-9",
        "meta_lo_s and meta_hi_s are given together",
        6,
    ),
    (
        "measure-share",
        f"measure m1 kind pex.attribution subject n cap_f 1e-15 share 1.5 artifact n.spef sha256 {SHA_A}",
        "share must be in \\[0,1\\]",
        6,
    ),
    (
        "measure-lvs-side",
        f"measure m1 kind lvs.mismatch subject n type net artifact l.rpt sha256 {SHA_A}",
        "requires layout or schematic",
        6,
    ),
    ("measure-unit-enum", r(SHIFT, "unit V", "unit volts"), "must be one of s, V, A", 6),
    (
        "measure-number",
        "measure m1 kind analog.op subject m corner tt region triode vgs_v 0.6V",
        "must be a signed decimal",
        6,
    ),
    ("measure-repeated-key", "measure m1 kind ms.edge subject c event e t_s 1 t_s 2", "measure repeats a key", 6),
    (
        "measure-reserved-key",
        "measure m1 kind ms.edge subject c event e t_s 1 corner tt",
        "attribute 'corner' is repeated or out of order",
        6,
    ),
    # ---- completeness
    ("partial-needs-reason", TRACE + " status partial", "status partial requires reason", 6),
    ("unsupported-needs-reason", TRACE + " status unsupported", "status unsupported requires reason", 6),
    ("truncated-needs-partial", TRACE + " status ok truncated 5", "truncated requires status partial", 6),
    (
        "truncated-exceeds-listed",
        TRACE + " status partial reason b truncated 2\n  candidate a tick 1 phase at\n  candidate b tick 2 phase at",
        "truncated total 2 must exceed the 2 rows listed",
        6,
    ),
    # ---- mapping bind
    ("method-needs-relation", "bind rtl:a -> gate:b method name", "bind with a mapping method requires a relation", 6),
    (
        "mapping-confidence-range",
        r(MAP, "proposed", "confidence 1.5 proposed"),
        "confidence must be in \\[0,1\\], got 1.5",
        6,
    ),
    ("observed-needs-run", MAP + " observed 0-10", "bind observed interval requires run", 6),
    ("observed-order", MAP + " run ra observed 10-5", "span hi < lo", 6),
    ("method-repeated", MAP + " method name", "bind attribute 'method' is repeated", 6),
    (
        "ambiguous-needs-proposed",
        "bind rtl:a -> gate:b relation heuristically_matches method name\n  ambiguous gate:c",
        "must be trust proposed",
        7,
    ),
    ("ambiguous-repeats-target", MAP + "\n  ambiguous gate:b", "ambiguous candidate gate:b repeats the bind target", 7),
    ("ambiguous-confidence", MAP + "\n  ambiguous gate:c confidence 2", "confidence must be in \\[0,1\\], got 2", 7),
    # ---- syntax, ordering, child rows, cites
    (
        "out-of-order",
        "driver d1 run ra tick 1 signal q phase at kind const value 0 check ok",
        "driver attribute 'signal' is repeated or out of order",
        6,
    ),
    ("repeated-field", CONST + " check ok", "driver attribute 'check' is repeated or out of order", 6),
    ("missing-required", r(CONST, " phase at", ""), "driver missing required 'phase'", 6),
    ("unexpected-attribute", CONST + " colour red", "unexpected driver attribute 'colour'", 6),
    (
        "child-without-parent",
        "  input q role data value 0 tick 1 phase at",
        "input row must follow a driver statement",
        6,
    ),
    (
        "child-wrong-parent",
        TRACE + "\n  input q role data value 0 tick 1 phase at",
        "input row must follow a driver statement",
        7,
    ),
    (
        "child-after-other-row",
        CONST + "\n" + SITE + '\n  guard 0 text "a" truth true',
        "guard row must follow a driver or noload statement",
        8,
    ),
    (
        "child-four-spaces",
        DRV + "\n    input top.d role data value 0 tick 1 phase pre",
        "input row must be indented two spaces under its driver",
        7,
    ),
    (
        "child-at-column-zero",
        DRV + "\ninput top.d role data value 0 tick 1 phase pre",
        "input row must be indented two spaces under its driver",
        7,
    ),
    ("two-cites", CONST + " @ a.sv:1 @ a.sv:2", "driver takes at most one @ path:line cite", 6),
    ("lineless-cite", CONST + " @ a.sv", "driver cite requires path:line", 6),
    ("timescale", f"run rc capture c.vcd sha256 {SHA_C} format vcd timescale 2ps", "timescale must be 1\\|10\\|100", 6),
    (
        "capture-digest",
        "run rc capture c.vcd sha256 abc format vcd timescale 1ps",
        "artifact sha256 must be 64 hex digits",
        6,
    ),
    (
        "run-window-order",
        f"run rc capture c.vcd sha256 {SHA_C} format vcd timescale 1ps window 10-5",
        "span hi < lo",
        6,
    ),
    (
        "version-needs-simulator",
        f"run rc capture c.vcd sha256 {SHA_C} format vcd timescale 1ps version 5",
        "run version requires simulator",
        6,
    ),
    (
        "netlist-needs-celllib",
        f"design d1 view netlist top core artifact c.v sha256 {SHA_A}",
        "netlist requires at least one celllib",
        6,
    ),
    (
        "design-define",
        f"design d1 view rtl top core artifact c.v sha256 {SHA_A} define 1X",
        "define must be NAME or NAME=VALUE",
        6,
    ),
    ("tick-integer", r(CONST, "tick 1", "tick 1.5"), "expected a non-negative decimal integer, got '1.5'", 6),
    ("slice-syntax", r(DRV, "slice [3:0]", "slice [0:3]"), "slice must be \\[msb:lsb\\] with msb >= lsb >= 0", 6),
    (
        "evidence-window-phase",
        "evidence e9 provenance deterministic_observation cite wave q time 1-5 phase pre",
        "phase applies to a point cite",
        6,
    ),
    ("wave-phase", "wave q time 1 value 0 phase mid", "unknown phase 'mid'", 6),
]

ENUMS = [
    ("phase", r(CONST, "phase at", "phase post"), "unknown phase 'post'", 6),
    ("driver-kind", r(CONST, "kind const", "kind wire"), "unknown driver kind 'wire'", 6),
    ("check", r(CONST, "check ok", "check maybe"), "unknown check 'maybe'", 6),
    ("format", f"run rc capture c.vcd sha256 {SHA_C} format fsdb timescale 1ps", "unknown capture format 'fsdb'", 6),
    ("design-view", f"design d1 view gds top core artifact c.v sha256 {SHA_A}", "unknown design view 'gds'", 6),
    ("role", DRV + "\n" + r(INP, "role data", "role mux"), "unknown input role 'mux'", 7),
    ("truth", DRV + '\n  guard 0 text "a" truth maybe', "unknown guard truth 'maybe'", 7),
    ("edge", r(DRV, "edge posedge", "edge rising"), "unknown edge 'rising'", 6),
    ("boundary", r(TRACE, "boundary decision", "boundary clock"), "unknown trace boundary 'clock'", 6),
    ("align", r(DIV, "align tick", "align cycle"), "unknown align 'cycle'", 6),
    ("diverge-result", r(DIV, "result differs", "result same"), "unknown diverge result 'same'", 6),
    ("run-side", DIV + "\n  only c q2", "unknown run side 'c'", 7),
    ("x-class", r(XC, "class false_x_pessimism", "class pessimism"), "unknown x class 'pessimism'", 6),
    ("proven", r(XC, "proven 1", "proven x"), "unknown proven value 'x'", 6),
    ("rdw", r(MR, "latency 1", "latency 1 rdw first"), "unknown read-during-write mode 'first'", 6),
    ("lane-state", "memwrite w1 read m1 run ra lane 0 state partial", "unknown lane state 'partial'", 6),
    ("alias", MR + "\n" + MW + " alias maybe", "unknown alias flag 'maybe'", 7),
    ("sdf-check", r(SC, "check setup", "check skew"), "unknown SDF check 'skew'", 6),
    ("time-unit", r(SC, "unit ns", "unit sec"), "unknown time unit 'sec'", 6),
    ("sdf-corner", r(SC, "corner typ", "corner tt"), "unknown SDF corner 'tt'", 6),
    ("timing-result", r(SC, "result pass", "result fail"), "unknown timing result 'fail'", 6),
    ("arc-result", r(SA, "result ok", "result pass"), "unknown arc result 'pass'", 6),
    ("uncertain", Q + " uncertain maybe", "unknown uncertain flag 'maybe'", 6),
    ("status", TRACE + " status done", "unknown status 'done'", 6),
    ("mapping-method", r(MAP, "method name", "method guess"), "unknown mapping method 'guess'", 6),
]


@pytest.mark.parametrize("case, body, message, line", NEGATIVE, ids=[c[0] for c in NEGATIVE])
def test_validation_rule_fails_with_message_and_line(case, body, message, line):
    with pytest.raises(TofParseError, match=message) as exc:
        parse_body(body)
    assert exc.value.line_no == line, f"{case}: {exc.value}"


@pytest.mark.parametrize("case, body, message, line", ENUMS, ids=[c[0] for c in ENUMS])
def test_unknown_enum_token_names_the_line(case, body, message, line):
    with pytest.raises(TofParseError, match=message) as exc:
        parse_body(body)
    assert exc.value.line_no == line, f"{case}: {exc.value}"


def test_fail_only_rows_are_rejected_on_ip_documents():
    with pytest.raises(TofParseError, match="driver statement is only valid in a fail document") as exc:
        parse_tapeout("tapeout 1\nip blk\n\n" + CONST + "\n")
    assert exc.value.line_no == 4


def test_legacy_bind_confidence_stays_lenient_without_a_method():
    """Additive only: a pre-existing bind with an out-of-range confidence parsed before and still does."""
    doc = parse_tapeout("tapeout 1\nsoc s\n\nbind interrupt:a -> signal:b confidence 1.5 proposed\n")
    assert doc.binds[0].confidence == 1.5


def test_readme_samplers_parse():
    blocks = re.findall(
        r"```\n(tapeout 1\n.*?)```", (Path(__file__).parent.parent / "README.md").read_text(), re.DOTALL
    )
    docs = [parse_tapeout(b) for b in blocks]
    assert [d.subject_kind for d in docs] == ["ip", "fail", "fail", "fail"]
    debug = docs[3]
    assert ([r.run_id for r in debug.runs], [d.driver_id for d in debug.drivers]) == (
        ["r-broken", "r-fixed"],
        ["drv-507", "drv-529"],
    )
    assert (debug.sdfchecks[0].slack, debug.measures[0].kind) == ("-0.04", "layout.drc_cluster")


def test_bind_dedupe_keeps_mapping_binds_that_differ_only_in_new_fields():
    body = (
        "bind signal:a -> signal:b relation heuristically_matches proposed method name run ra\n"
        "bind signal:a -> signal:b relation heuristically_matches proposed method fingerprint run rb\n"
        "  ambiguous signal:c\n"
        "bind signal:a -> signal:b relation heuristically_matches proposed method name run ra"
    )
    doc = parse_body(body)
    assert [(b.method, b.run, [str(c.target) for c in b.ambiguous]) for b in doc.binds] == [
        ("name", "ra", []),
        ("fingerprint", "rb", ["signal:c"]),
    ]


def test_mapping_confidence_roundtrips_exactly():
    body = (
        "bind rtl:a -> gate:b relation heuristically_matches confidence 0.123456789 proposed method fingerprint\n"
        "  ambiguous gate:c confidence 0.987654321"
    )
    doc = parse_body(body)
    text = emit_document(doc)
    assert "confidence 0.123456789 proposed method fingerprint\n  ambiguous gate:c confidence 0.987654321\n" in text
    assert parse_tapeout(text) == doc


def test_run_without_window_does_not_bound_ticks():
    doc = parse_tapeout(
        f"tapeout 1\nfail t.a\n\nrun rw capture a.vcd sha256 {SHA_A} format vcd timescale 1ps\n"
        "driver d1 run rw signal q tick 999999 phase at kind const value 0 check ok\n"
    )
    assert doc.drivers[0].tick == 999999
