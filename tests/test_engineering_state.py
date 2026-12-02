"""Engineering-state statements: wave windows, hop parents, typed binds, coverage, regview, omitted.

Expected values are hand-written literals (fixture facts Tapeout's tests lock), not emit-then-parse of the
same object. Every statement has a parse -> model -> emit -> parse round trip against a literal canonical form.
"""

from pathlib import Path

import pytest

from tof import (
    MAPPING_RELATIONS,
    Bind,
    BindTrust,
    CoverageFact,
    CoverageMetric,
    EvidenceFact,
    FailSnapshot,
    NodeRef,
    Provenance,
    TapeoutDocument,
    TofParseError,
    emit_bind,
    emit_document,
    emit_fail,
    parse_tapeout,
)

EXAMPLES = Path(__file__).parent.parent / "examples"

FAIL_HDR = "tapeout 1\nfail t.a\n\n"

# Canonical form of examples/stall_fail.tapeout, written by hand. Comments in the example are dropped;
# atoms with '-' are quoted (`revision "ot-hops"`), ids are never quoted (`ot-hops-h-div`).
STALL_CANONICAL = """\
tapeout 1
fail stall_tb.dut_bug revision b16f2be75d2f stage sim tool verilator

wave stall_tb.u_dut.rdata_o time 25 value 0xa5 @ wave.vcd
wave stall_tb.u_dut.rdata_o time 35 value 0x5a @ wave.vcd
file sim.txt fileset fail
file wave.vcd fileset fail
file stall_inject.sv fileset fail
file tb.sv fileset fail
ext vendor tapeout key run.id value "ot-hops"
bind evidence:e-wave -> evidence:e-div relation derived_from exact producer investigate valid_from b16f2be75d2f evidence e-wave
bind evidence:e-det -> evidence:e-wave relation derived_from exact producer investigate valid_from b16f2be75d2f evidence e-det

claim ot-hops-h-div subject causal predicate first_divergence value "stall_tb.u_dut.rdata_o@25-35" validity supported scope hop:first_divergence revision "ot-hops" producer investigate evidence e-div
claim ot-hops-h-src subject causal predicate source value stall_inject.sv:40 validity supported scope hop:source revision "ot-hops" producer investigate evidence e-wave
claim ot-hops-h-det subject causal predicate detection value tb.sv:31 validity supported scope hop:detection revision "ot-hops" producer investigate evidence e-det
claim ot-hops-claim subject failure predicate ownership value rtl_dut validity supported ownership rtl_dut scope bundle:dut_bug revision b16f2be75d2f producer investigate evidence e-wave

evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25-35 note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-wave provenance deterministic_observation cite stall_inject.sv:40 parent e-div note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-det provenance deterministic_observation cite tb.sv:31 parent e-wave note "detection site, not owner"

omitted evidence:e-log reason policy classification restricted
"""

# What Tapeout's bridge emitted before the window/parent/relation grammar existed (captured 2026-09-05 from
# `Kernel.to_tapeout` on the opentitan_prim_fifo_sync dut_bug bundle). It must keep parsing unchanged.
PRE_WINDOW_BRIDGE_OUTPUT = """\
tapeout 1
fail stall_tb.dut_bug stage sim tool verilator
bind evidence:e-wave -> evidence:e-div
bind evidence:e-det -> evidence:e-wave

claim ot-hops-h-div subject causal predicate first_divergence value "stall_tb.u_dut.rdata_o@25-35" validity supported evidence e-div
claim ot-hops-h-src subject causal predicate source value stall_inject.sv:40 validity supported evidence e-wave
claim ot-hops-h-det subject causal predicate detection value tb.sv:31 validity supported evidence e-det
claim ot-hops-claim subject failure predicate ownership value rtl_dut validity supported ownership rtl_dut evidence e-wave

evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25 note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-wave provenance deterministic_observation cite stall_inject.sv:40 note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-det provenance deterministic_observation cite tb.sv:31 note "detection site, not owner"
"""


# --------------------------------------------------------------------------- examples


def test_stall_example_canonical_form_is_the_literal():
    doc = parse_tapeout((EXAMPLES / "stall_fail.tapeout").read_text())
    assert emit_document(doc) == STALL_CANONICAL
    again = parse_tapeout(STALL_CANONICAL)
    assert emit_document(again) == STALL_CANONICAL


def test_stall_example_facts():
    doc = parse_tapeout(STALL_CANONICAL)
    assert doc.subject_kind == "fail"
    assert doc.revision == "b16f2be75d2f"
    assert doc.fail is not None and doc.fail.revision == "b16f2be75d2f"
    div = {e.evidence_id: e for e in doc.evidence}
    assert div["e-div"].wave_signal == "stall_tb.u_dut.rdata_o"
    assert div["e-div"].wave_time == 25
    assert div["e-div"].wave_time_hi == 35
    assert div["e-div"].cite == "wave stall_tb.u_dut.rdata_o time 25-35"
    assert div["e-div"].parent is None
    assert div["e-wave"].parent == "e-div"
    assert div["e-wave"].cite == "stall_inject.sv:40"
    assert div["e-det"].parent == "e-wave"
    assert div["e-det"].cite == "tb.sv:31"
    assert div["e-det"].note == "detection site, not owner"
    claims = {c.claim_id: c for c in doc.claims}
    assert claims["ot-hops-h-div"].value == "stall_tb.u_dut.rdata_o@25-35"
    assert claims["ot-hops-h-div"].scope == "hop:first_divergence"
    assert claims["ot-hops-h-div"].revision == "ot-hops"
    assert claims["ot-hops-h-div"].producer == "investigate"
    assert claims["ot-hops-h-div"].evidence_ids == ["e-div"]
    assert claims["ot-hops-claim"].ownership == "rtl_dut"
    assert claims["ot-hops-claim"].evidence_ids == ["e-wave"]
    binds = {(str(b.source), str(b.target)): b for b in doc.binds}
    hop = binds[("evidence:e-wave", "evidence:e-div")]
    assert hop.relation == "derived_from"
    assert hop.trust is BindTrust.EXACT
    assert hop.producer == "investigate"
    assert hop.valid_from == "b16f2be75d2f"
    assert hop.valid_until is None
    assert hop.evidence_ids == ["e-wave"]
    assert doc.fail.extensions[0].vendor == "tapeout"
    assert doc.fail.extensions[0].key == "run.id"
    assert doc.fail.extensions[0].value == "ot-hops"
    assert len(doc.omitted) == 1
    assert str(doc.omitted[0].ref) == "evidence:e-log"
    assert doc.omitted[0].reason == "policy"
    assert doc.omitted[0].classification == "restricted"
    assert [(w.signal, w.time, w.value) for w in doc.fail.waves] == [
        ("stall_tb.u_dut.rdata_o", 25, "0xa5"),
        ("stall_tb.u_dut.rdata_o", 35, "0x5a"),
    ]


def test_coverage_example_roundtrip_and_facts():
    text = (EXAMPLES / "picorv32_coverage.tapeout").read_text()
    doc = parse_tapeout(text)
    assert doc.subject_kind == "ip"
    assert doc.revision == "0836050971b3"
    assert len(doc.coverage) == 1
    cov = doc.coverage[0]
    assert cov.coverage_id == "cov-up"
    assert cov.tool == "verilator"
    assert cov.version == "5.050"
    assert cov.testbench == "testbench.v"
    assert cov.seed is None
    assert cov.revision == "0836050971b3"
    assert cov.file == "picorv32.v"
    assert [(m.kind, m.hit, m.total) for m in cov.metrics] == [
        ("line", 167, 180),
        ("toggle", 6933, 8630),
        ("branch", 400, 474),
        ("expr", 656, 804),
    ]
    assert [a.path for a in cov.artifacts] == ["picorv32.v", "testbench.v", "testbench_cov.cc", "firmware.hex"]
    assert cov.artifacts[0].sha256 == "0836050971b3c6cdd28ac3b1e5719a67fb645161912bef1e472e63995ceb0622"
    assert cov.artifacts[3].sha256 == "ef642da74eba8c3a59cb9eb362f769095de804207efca905159a110d458d1161"
    assert cov.source.artifact == "coverage.dat" and cov.source.line == 1
    assert len(doc.evidence) == 37
    assert all(e.parent == "cov-up" for e in doc.evidence)
    lines = [int(e.cite.rpartition(":")[2]) for e in doc.evidence]
    assert lines[:5] == [208, 209, 333, 334, 335]
    assert lines[-3:] == [1807, 1808, 1809]
    claims = {c.claim_id: c for c in doc.claims}
    assert claims["cov-up-line"].value == "167/180"
    assert claims["cov-up-line"].scope == "testbench=upstream verilator=5.050 annotate_min=1"
    assert claims["cov-up-line"].evidence_ids == ["cov-up"]
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1
    assert (
        "coverage cov-up tool verilator version 5.050 testbench testbench.v revision 0836050971b3 "
        "file picorv32.v line 167/180 toggle 6933/8630 branch 400/474 expr 656/804 artifact picorv32.v sha256 "
        "0836050971b3c6cdd28ac3b1e5719a67fb645161912bef1e472e63995ceb0622"
    ) in c1


def test_regview_example_roundtrip_and_facts():
    doc = parse_tapeout((EXAMPLES / "sha256_regview.tapeout").read_text())
    views = {v.regview_id: v for v in doc.regviews}
    rdl = views["e-rdl-ctrl"]
    assert rdl.view == "rdl"
    assert rdl.golden is True
    assert rdl.register_ref == "SHA256_CTRL"
    assert rdl.field_ref == "INIT"
    assert rdl.offset == 0x10
    assert rdl.bit == 0
    assert rdl.access is None
    assert [str(s) for s in rdl.sources] == ["sha256_reg.rdl:95", "sha256_reg.rdl:77"]
    fw = views["e-fw-ctrl"]
    assert fw.view == "firmware"
    assert fw.golden is False
    assert fw.offset == 0x14
    assert fw.bit == 1
    assert fw.access is not None and fw.access.value == "write"
    assert [str(s) for s in fw.sources] == ["sha256_fw.c:12"]
    claim = doc.claims[0]
    assert claim.validity == "refuted"
    assert claim.evidence_ids == ["e-rdl-ctrl", "e-syn-ctrl", "e-fw-ctrl"]
    bind = next(b for b in doc.binds if str(b.target) == "firmware:SHA256_CTRL")
    assert bind.relation == "heuristically_matches"
    assert bind.trust is BindTrust.PROPOSED
    assert bind.evidence_ids == ["e-rdl-ctrl", "e-fw-ctrl"]
    c1 = emit_document(doc)
    assert emit_document(parse_tapeout(c1)) == c1
    assert (
        "regview e-rdl-ctrl view rdl golden register SHA256_CTRL field INIT offset 0x00000010 bit 0 "
        "@ sha256_reg.rdl:95 @ sha256_reg.rdl:77"
    ) in c1


# --------------------------------------------------------------------------- wave window


def test_wave_window_cite_roundtrips_and_point_cite_still_valid():
    doc = parse_tapeout(
        FAIL_HDR
        + "evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25-35\n"
        + "evidence e1 provenance deterministic_observation cite wave dut.result_o time 75000\n"
    )
    win, point = doc.evidence
    assert (win.wave_signal, win.wave_time, win.wave_time_hi) == ("stall_tb.u_dut.rdata_o", 25, 35)
    assert (point.wave_signal, point.wave_time, point.wave_time_hi) == ("dut.result_o", 75000, None)
    assert point.cite == "wave dut.result_o time 75000"
    emitted = emit_document(doc)
    assert "cite wave stall_tb.u_dut.rdata_o time 25-35\n" in emitted
    assert "cite wave dut.result_o time 75000\n" in emitted


def test_wave_window_from_model_fields_emits_literal_line():
    ev = EvidenceFact(
        evidence_id="e-div",
        provenance="deterministic_observation",
        cite="ignored-when-wave-fields-set",
        wave_signal="stall_tb.u_dut.rdata_o",
        wave_time=25,
        wave_time_hi=35,
    )
    doc = TapeoutDocument(subject_kind="fail", subject_name="t.a", fail=FailSnapshot(test="t.a"), evidence=[ev])
    assert emit_document(doc) == (
        "tapeout 1\nfail t.a\n\n"
        "evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25-35\n"
    )


@pytest.mark.parametrize(
    "span, message",
    [
        ("35-25", "hi < lo"),
        ("25-", "decimal integers"),
        ("-35", "decimal integers"),
        ("a-b", "decimal integers"),
        ("25-35-45", "decimal integers"),
    ],
)
def test_malformed_wave_window_raises(span, message):
    with pytest.raises(TofParseError, match=message):
        parse_tapeout(FAIL_HDR + f"evidence e1 provenance deterministic_observation cite wave dut.q time {span}\n")


def test_wave_window_model_rejects_hi_below_lo():
    with pytest.raises(ValueError, match="hi < lo"):
        EvidenceFact(
            evidence_id="e1",
            provenance="deterministic_observation",
            cite="x",
            wave_signal="q",
            wave_time=35,
            wave_time_hi=25,
        )


# --------------------------------------------------------------------------- hop parents / dangling ids


def test_evidence_parent_chain_roundtrips():
    text = (
        FAIL_HDR
        + "evidence e-div provenance deterministic_observation cite wave dut.q time 25-35\n"
        + "evidence e-wave provenance deterministic_observation cite inject.sv:40 parent e-div\n"
        + 'evidence e-det provenance deterministic_observation cite tb.sv:31 parent e-wave note "detection site, not owner"\n'
    )
    doc = parse_tapeout(text)
    assert [(e.evidence_id, e.parent) for e in doc.evidence] == [
        ("e-div", None),
        ("e-wave", "e-div"),
        ("e-det", "e-wave"),
    ]
    assert emit_document(doc) == text


def test_claim_referencing_undeclared_evidence_raises():
    with pytest.raises(TofParseError, match="claim c1 references evidence id 'e-ghost'") as exc:
        parse_tapeout(FAIL_HDR + "claim c1 subject s predicate p value v validity supported evidence e-ghost\n")
    assert exc.value.line_no == 4


def test_evidence_parent_undeclared_raises():
    with pytest.raises(TofParseError, match="evidence e-wave parent references evidence id 'e-div'"):
        parse_tapeout(
            FAIL_HDR + "evidence e-wave provenance deterministic_observation cite inject.sv:40 parent e-div\n"
        )


def test_evidence_cannot_be_its_own_parent():
    with pytest.raises(TofParseError, match="own parent"):
        parse_tapeout(FAIL_HDR + "evidence e1 provenance deterministic_observation cite a.sv:1 parent e1\n")


def test_bind_evidence_pointer_must_resolve():
    with pytest.raises(TofParseError, match="bind evidence:a -> evidence:b references evidence id 'e-x'"):
        parse_tapeout(FAIL_HDR + "bind evidence:a -> evidence:b relation derived_from evidence e-x\n")


def test_omitted_row_makes_reference_legal_but_not_a_declaration():
    doc = parse_tapeout(
        FAIL_HDR
        + "omitted evidence:e-r reason policy classification restricted\n"
        + "claim c-r subject failure predicate row value restricted validity inconclusive evidence e-r\n"
    )
    assert doc.evidence == []
    assert doc.claims[0].evidence_ids == ["e-r"]
    assert str(doc.omitted[0].ref) == "evidence:e-r"
    # an omitted claim id does not satisfy an evidence reference
    with pytest.raises(TofParseError, match="neither declared nor listed as omitted"):
        parse_tapeout(
            FAIL_HDR
            + "omitted claim:e-r reason policy\n"
            + "claim c-r subject failure predicate row value restricted validity inconclusive evidence e-r\n"
        )


def test_declaration_order_does_not_matter():
    doc = parse_tapeout(
        FAIL_HDR
        + "claim c1 subject s predicate p value v validity supported evidence e1\n"
        + "evidence e1 provenance deterministic_observation cite a.sv:1\n"
    )
    assert doc.claims[0].evidence_ids == ["e1"]


def test_duplicate_evidence_and_claim_ids_raise():
    with pytest.raises(TofParseError, match="duplicate evidence id 'e1' \\(first declared on line 4\\)"):
        parse_tapeout(
            FAIL_HDR
            + "evidence e1 provenance deterministic_observation cite a.sv:1\n"
            + "evidence e1 provenance deterministic_observation cite a.sv:2\n"
        )
    with pytest.raises(TofParseError, match="duplicate coverage id 'e1'"):
        parse_tapeout(
            FAIL_HDR
            + "evidence e1 provenance deterministic_observation cite a.sv:1\n"
            + "coverage e1 tool verilator file a.sv line 1/2 @ coverage.dat:1\n"
        )
    with pytest.raises(TofParseError, match="duplicate claim id 'c1'"):
        parse_tapeout(
            FAIL_HDR
            + "claim c1 subject s predicate p value v validity inconclusive\n"
            + "claim c1 subject s predicate p value w validity inconclusive\n"
        )


def test_dangling_cites_still_fail():
    with pytest.raises(TofParseError, match="path:line"):
        parse_tapeout(FAIL_HDR + "evidence e1 provenance deterministic_observation cite sim.log\n")
    with pytest.raises(TofParseError, match="line must be >= 1"):
        parse_tapeout(FAIL_HDR + "evidence e1 provenance deterministic_observation cite sim.log:0\n")
    with pytest.raises(TofParseError, match="coverage cite requires path:line"):
        parse_tapeout(FAIL_HDR + "coverage c1 tool verilator file a.v line 1/2 @ coverage.dat\n")
    with pytest.raises(TofParseError, match="coverage cite requires path:line"):
        parse_tapeout(FAIL_HDR + "coverage c1 tool verilator file a.v line 1/2\n")
    with pytest.raises(TofParseError, match="regview requires at least one"):
        parse_tapeout(FAIL_HDR + "regview r1 view rdl register CTRL offset 0x10\n")
    with pytest.raises(TofParseError, match="regview cite requires path:line"):
        parse_tapeout(FAIL_HDR + "regview r1 view rdl register CTRL offset 0x10 @ regs.rdl\n")


# --------------------------------------------------------------------------- typed bind


def test_bind_relation_vocabulary_roundtrips():
    expected = {
        "exact",
        "derived_from",
        "lowered_to",
        "split_into",
        "merged_from",
        "replicated_as",
        "optimized_into",
        "aliases",
        "heuristically_matches",
        "member_of",
    }
    assert MAPPING_RELATIONS == frozenset(expected)
    for relation in sorted(expected):
        doc = parse_tapeout(f"tapeout 1\nsoc s\n\nbind rtl:counter_q -> synth:_87_ relation {relation}\n")
        assert doc.binds[0].relation == relation
        assert emit_bind(doc.binds[0]) == f"bind rtl:counter_q -> synth:_87_ relation {relation}"


def test_unknown_relation_raises():
    # Tapeout's kernel token is `heuristic_match`; the grammar token (069/089) is `heuristically_matches`.
    with pytest.raises(TofParseError, match="unknown relation 'heuristic_match'"):
        parse_tapeout("tapeout 1\nsoc s\n\nbind rdl:X -> firmware:X relation heuristic_match\n")
    with pytest.raises(ValueError, match="unknown relation"):
        Bind(source=NodeRef(kind="rdl", name="X"), target=NodeRef(kind="firmware", name="X"), relation="near")


def test_bind_full_provenance_literal_roundtrip():
    line = (
        "bind rtl:counter_q -> synth:$auto$ff.cc:337:slice$120 relation split_into producer yosys "
        "valid_from 8b8ee086aef7 valid_until 0e953e2e05b5 evidence identity-1-yosys-src @ ibex_counter.sv:76"
    )
    text = (
        "tapeout 1\nsoc ibex\n\n"
        "evidence identity-1-yosys-src provenance deterministic_observation cite ibex_counter.sv:76\n" + line + "\n"
    )
    doc = parse_tapeout(text)
    bind = doc.binds[0]
    assert bind.source.kind == "rtl" and bind.source.name == "counter_q"
    assert bind.target.kind == "synth" and bind.target.name == "$auto$ff.cc:337:slice$120"
    assert bind.relation == "split_into"
    assert bind.trust is BindTrust.CONFIRMED
    assert bind.producer == "yosys"
    assert bind.valid_from == "8b8ee086aef7"
    assert bind.valid_until == "0e953e2e05b5"
    assert bind.evidence_ids == ["identity-1-yosys-src"]
    assert str(bind.provenance) == "ibex_counter.sv:76"
    assert emit_bind(bind) == line


def test_bind_trust_exact_roundtrips_and_confirmed_is_default():
    doc = parse_tapeout("tapeout 1\nsoc s\n\nbind synth:_87_ -> synth:ibex_counter relation member_of exact\n")
    assert doc.binds[0].trust is BindTrust.EXACT
    assert emit_bind(doc.binds[0]) == "bind synth:_87_ -> synth:ibex_counter relation member_of exact"
    default = parse_tapeout("tapeout 1\nsoc s\n\nbind a:x -> b:y confirmed\n").binds[0]
    assert default.trust is BindTrust.CONFIRMED
    assert emit_bind(default) == "bind a:x -> b:y"


def test_untyped_legacy_bind_has_no_relation():
    doc = parse_tapeout("tapeout 1\nsoc s\n\nbind field:dma.CONTROL.EN -> define:DMA_CONTROL_EN_MASK value 0x1\n")
    assert doc.binds[0].relation is None
    assert emit_bind(doc.binds[0]) == "bind field:dma.CONTROL.EN -> define:DMA_CONTROL_EN_MASK value 0x00000001"


def test_binds_differing_only_in_relation_are_distinct():
    doc = parse_tapeout(
        "tapeout 1\nsoc s\n\n"
        "bind synth:a -> synth:b relation aliases\n"
        "bind synth:a -> synth:b relation member_of\n"
        "bind synth:a -> synth:b relation aliases\n"
    )
    assert [b.relation for b in doc.binds] == ["aliases", "member_of"]


def test_node_kind_open_and_names_keep_yosys_characters():
    doc = parse_tapeout("tapeout 1\nsoc s\n\nbind synth:$auto$ff.cc:337:slice$127 -> synth:_94_ relation aliases\n")
    src = doc.binds[0].source
    assert src.kind == "synth"
    assert src.name == "$auto$ff.cc:337:slice$127"
    assert str(src) == "synth:$auto$ff.cc:337:slice$127"
    with pytest.raises(TofParseError, match="identifier"):
        parse_tapeout("tapeout 1\nsoc s\n\nbind sy-nth:a -> synth:b\n")


# --------------------------------------------------------------------------- coverage


def test_coverage_literal_roundtrip():
    line = (
        "coverage cov-ez tool verilator version 5.050 testbench testbench_ez.v seed 0 revision 0836050971b3 "
        "file picorv32.v line 47/156 artifact picorv32.v sha256 "
        "0836050971b3c6cdd28ac3b1e5719a67fb645161912bef1e472e63995ceb0622 @ coverage.dat:1"
    )
    doc = parse_tapeout(FAIL_HDR + line + "\n")
    cov = doc.coverage[0]
    assert (cov.coverage_id, cov.tool, cov.version, cov.testbench, cov.seed, cov.revision) == (
        "cov-ez",
        "verilator",
        "5.050",
        "testbench_ez.v",
        "0",
        "0836050971b3",
    )
    assert cov.file == "picorv32.v"
    assert [(m.kind, m.hit, m.total) for m in cov.metrics] == [("line", 47, 156)]
    assert cov.artifacts[0].path == "picorv32.v"
    assert emit_document(doc) == FAIL_HDR + line + "\n"


def test_coverage_id_is_evidence_for_claims_and_parents():
    doc = parse_tapeout(
        FAIL_HDR
        + "coverage cov-1 tool verilator file a.v line 1/2 @ coverage.dat:1\n"
        + "evidence u1 provenance deterministic_observation cite a.v:7 parent cov-1\n"
        + "claim c1 subject a.v predicate verilator_line_points_hit value 1/2 validity supported evidence cov-1 evidence u1\n"
    )
    assert doc.claims[0].evidence_ids == ["cov-1", "u1"]
    assert doc.evidence[0].parent == "cov-1"


def test_coverage_metric_kind_is_open_but_an_identifier():
    doc = parse_tapeout(FAIL_HDR + "coverage c1 tool questa file a.v fsm 3/9 assertion 12/12 @ ucis.db:1\n")
    assert [(m.kind, m.hit, m.total) for m in doc.coverage[0].metrics] == [("fsm", 3, 9), ("assertion", 12, 12)]
    with pytest.raises(TofParseError, match="unexpected coverage attribute"):
        parse_tapeout(FAIL_HDR + "coverage c1 tool questa file a.v fsm-cov 3/9 @ ucis.db:1\n")


@pytest.mark.parametrize(
    "body, message",
    [
        ("coverage c1 tool verilator file a.v line 181/180 @ coverage.dat:1", "hit > total"),
        ("coverage c1 tool verilator file a.v line 167:180 @ coverage.dat:1", "<hit>/<total>"),
        ("coverage c1 tool verilator file a.v line 167/ @ coverage.dat:1", "<hit>/<total>"),
        ("coverage c1 tool verilator file a.v line 1/2 line 2/2 @ coverage.dat:1", "duplicate coverage metric"),
        ("coverage c1 tool verilator file a.v line 1/2 artifact a.v sha256 0836050971b3 @ coverage.dat:1", "64 hex"),
        ("coverage c1 tool verilator line 1/2 @ coverage.dat:1", "expected 'file'"),
    ],
)
def test_malformed_coverage_raises(body, message):
    with pytest.raises(TofParseError, match=message):
        parse_tapeout(FAIL_HDR + body + "\n")


def test_coverage_model_rejects_bad_metric_and_digest():
    with pytest.raises(ValueError, match="hit <= total"):
        CoverageMetric(kind="line", hit=2, total=1)
    with pytest.raises(ValueError, match="64 hex"):
        CoverageFact(
            coverage_id="c",
            tool="verilator",
            file="a.v",
            artifacts=[{"path": "a.v", "sha256": "abc"}],
            source=Provenance(artifact="coverage.dat", line=1, extractor="t"),
        )
    with pytest.raises(ValueError, match="path:line"):
        CoverageFact(
            coverage_id="c", tool="verilator", file="a.v", source=Provenance(artifact="coverage.dat", extractor="t")
        )


# --------------------------------------------------------------------------- regview


def test_regview_literal_roundtrip_minimal_and_full():
    minimal = "regview r1 view rdl register CTRL offset 0x00000010 @ regs.rdl:9"
    full = "regview r2 view firmware register CTRL field EN offset 0x00000014 bit 1 access write @ fw.c:12 @ fw.c:7"
    doc = parse_tapeout(FAIL_HDR + minimal + "\n" + full + "\n")
    r1, r2 = doc.regviews
    assert (r1.view, r1.golden, r1.register_ref, r1.field_ref, r1.offset, r1.bit, r1.access) == (
        "rdl",
        False,
        "CTRL",
        None,
        0x10,
        None,
        None,
    )
    assert (r2.view, r2.register_ref, r2.field_ref, r2.offset, r2.bit, r2.access.value) == (
        "firmware",
        "CTRL",
        "EN",
        0x14,
        1,
        "write",
    )
    assert [str(s) for s in r2.sources] == ["fw.c:12", "fw.c:7"]
    assert emit_document(doc) == FAIL_HDR + minimal + "\n" + full + "\n"


@pytest.mark.parametrize(
    "body, message",
    [
        ("regview r1 view rd-l register CTRL offset 0x10 @ a.rdl:1", "identifier"),
        ("regview r1 view rdl register CTRL offset 16 @ a.rdl:1", "0x-prefixed"),
        ("regview r1 view rdl register CTRL offset 0x10 access peek @ a.rdl:1", "unknown register access"),
        ("regview r1 view rdl register CTRL offset 0x10 golden @ a.rdl:1", "unexpected regview attribute"),
        ("regview r1 view rdl golden golden register CTRL offset 0x10 @ a.rdl:1", "expected 'register'"),
    ],
)
def test_malformed_regview_raises(body, message):
    with pytest.raises(TofParseError, match=message):
        parse_tapeout(FAIL_HDR + body + "\n")


def test_regview_ids_are_evidence_for_a_mismatch_claim():
    doc = parse_tapeout(
        FAIL_HDR
        + "regview e-rdl view rdl golden register CTRL field EN offset 0x10 bit 0 @ regs.rdl:95\n"
        + "regview e-fw view firmware register CTRL field EN offset 0x14 bit 1 access write @ fw.c:12\n"
        + "claim c1 subject CTRL predicate offset_and_lsb_match_golden_rdl value false validity refuted evidence e-rdl evidence e-fw\n"
        + "bind rdl:CTRL -> firmware:CTRL relation heuristically_matches proposed evidence e-rdl evidence e-fw\n"
    )
    assert doc.claims[0].evidence_ids == ["e-rdl", "e-fw"]
    assert doc.binds[0].evidence_ids == ["e-rdl", "e-fw"]
    assert [v.golden for v in doc.regviews] == [True, False]


# --------------------------------------------------------------------------- fail revision / facets / compat


def test_fail_revision_roundtrips_in_header():
    doc = parse_tapeout("tapeout 1\nfail alu_pipe.directed revision r19 seed 1 stage sim tool verilator\n")
    assert doc.revision == "r19"
    assert doc.fail.revision == "r19"
    assert emit_document(doc) == "tapeout 1\nfail alu_pipe.directed revision r19 seed 1 stage sim tool verilator\n"


def test_document_revision_reaches_fail_header_without_snapshot_field():
    """Tapeout's bridge sets TapeoutDocument.revision only; it must not be dropped on emit."""
    doc = TapeoutDocument(subject_kind="fail", subject_name="t.a", revision="run-1", fail=FailSnapshot(test="t.a"))
    assert emit_document(doc) == 'tapeout 1\nfail t.a revision "run-1"\n'
    assert parse_tapeout(emit_document(doc)).revision == "run-1"
    assert emit_fail(FailSnapshot(test="t.a"), revision="r2") == "tapeout 1\nfail t.a revision r2\n"


def test_unknown_facet_survives_roundtrip_in_fail_document():
    text = (
        FAIL_HDR
        + "ext vendor verilator key coverage.dat_sha256 value d87be62cfc99d6f5ebe92d57e0e61d9d9a5e2b7b5797ae95a19ccd66e16eae07\n"
        + "ext vendor verilator key coverage.testbench value upstream\n"
        + "ext vendor acme key nobody.knows.this value 42\n"
    )
    doc = parse_tapeout(text)
    facets = {(e.vendor, e.key): e.value for e in doc.fail.extensions}
    assert facets[("verilator", "coverage.testbench")] == "upstream"
    assert (
        facets[("verilator", "coverage.dat_sha256")]
        == "d87be62cfc99d6f5ebe92d57e0e61d9d9a5e2b7b5797ae95a19ccd66e16eae07"
    )
    assert facets[("acme", "nobody.knows.this")] == 42
    emitted = emit_document(doc)
    assert "ext vendor acme key nobody.knows.this value 42\n" in emitted
    assert emit_document(parse_tapeout(emitted)) == emitted


def test_pre_window_bridge_output_still_parses_unchanged():
    doc = parse_tapeout(PRE_WINDOW_BRIDGE_OUTPUT)
    assert doc.revision is None
    div = next(e for e in doc.evidence if e.evidence_id == "e-div")
    assert (div.wave_signal, div.wave_time, div.wave_time_hi, div.parent) == ("stall_tb.u_dut.rdata_o", 25, None, None)
    assert all(b.relation is None and b.trust is BindTrust.CONFIRMED for b in doc.binds)
    c1 = emit_document(doc)
    assert "cite wave stall_tb.u_dut.rdata_o time 25 note" in c1
    assert "time 25-" not in c1
    assert emit_document(parse_tapeout(c1)) == c1


def test_new_statements_rejected_outside_fail_body_only_when_unknown():
    # coverage/regview/omitted are additive on ip and soc too; an unknown keyword still fails.
    doc = parse_tapeout(
        "tapeout 1\nsoc chip\n\n"
        "coverage c1 tool verilator file a.v line 1/2 @ coverage.dat:1\n"
        "regview r1 view rdl register CTRL offset 0x10 @ a.rdl:1\n"
        "omitted evidence:e9 reason context_budget\n"
    )
    assert len(doc.coverage) == 1 and len(doc.regviews) == 1 and len(doc.omitted) == 1
    with pytest.raises(TofParseError, match="unknown statement"):
        parse_tapeout(FAIL_HDR + "hop e1 -> e2\n")
