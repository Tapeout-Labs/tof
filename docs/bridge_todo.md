# Bridge handoff: what `src/tapeout/tof/bridge.py` should emit and read

Scope: the Tapeout side (`kernel_to_tapeout` / `kernel_from_tapeout`). Nothing here is
implemented in Tapeout yet; this note is for whoever wires it after the `deps` / `coverage`
workers land. TOF side is done and locked by `tests/test_engineering_state.py`
(151 tests total, 2026-09-05).

Every example below uses values observed on 2026-09-05 by running Tapeout's own workflows on
`/tmp` copies of its fixtures (`investigate` on `opentitan_prim_fifo_sync/bundles/dut_bug`,
`tapeout identity` on `ibex_counter`, `run_registers` on `caliptra_sha256_reg`) and the
measured PicoRV32 coverage baseline. They are not invented.

## 0. Two things that are broken today (verified)

1. **`kernel_to_tapeout` crashes on any kernel with tool-view mapping endpoints.**
   `Kernel.load("/tmp/ibex-identity/kernel.json").to_tapeout()` →
   `ValueError: 'synth' is not a valid NodeKind`. `bridge._node()` calls `NodeKind(kind_s)`.
   TOF's `node_kind` is now any identifier and `NodeRef.kind` is a `str`. Fix:

   ```python
   def _node(raw: str) -> NodeRef:
       kind_s, name = raw.split(":", 1)
       return NodeRef(kind=kind_s, name=name)
   ```

   `NodeKind` still exists as the well-known list; do not gate on it. `str(bind.source)` on
   the read side is unchanged.

2. **`revision` is dropped on emit.** `kernel_to_tapeout(..., revision=...)` sets
   `TapeoutDocument.revision`, but the old `fail` header had no revision slot, so
   `tapeout tof index` read every fail export back as `r0`. TOF now emits
   `fail <test> revision <atom> ...` from `doc.revision` (or `FailSnapshot.revision`).
   Nothing to change on the emit side for this to start working; on the read side use
   `doc.revision` / `doc.fail.revision` instead of defaulting to `r0`.

## 1. Token mapping (kernel ↔ grammar)

| Kernel (`tof/kernel.py`) | TOF statement / token | Note |
|---|---|---|
| `Mapping.relation = "heuristic_match"` | `relation heuristically_matches` | The only renamed token. Rule 069 says `heuristic_match`, rule 089 says `heuristically_matches`; the grammar follows the owner's explicit list (089). Map both ways in the bridge. |
| `Mapping.relation` other values | `relation <same>` | `exact derived_from lowered_to split_into merged_from replicated_as optimized_into aliases member_of` are identical. |
| `Mapping.confidence = "exact"` | trust `exact` | New tier. |
| `Mapping.confidence = "confirmed"` | trust `confirmed` | Default; not emitted. |
| `Mapping.confidence = "proposed"` | trust `proposed` | |
| `Mapping.confidence = "heuristic_match"` | trust `proposed` | The relation, not the trust, carries "heuristic". |
| `Mapping.producer` | `producer <atom>` | |
| `Mapping.valid_from` / `valid_until` | `valid_from <atom>` / `valid_until <atom>` | See §4 on the identity string. |
| `Mapping.evidence_ids` | `evidence <id>`… | Must resolve in the document (§7). |
| `Mapping.mapping_id` | — | Not in the grammar. Read side derives `f"{src}->{dst}"` today; TOF keeps two binds that differ only in `relation` as two facts, so key the derived id on `(src, dst, relation)` or one of them is lost on ingest. |
| `KernelEvent(kind=EVIDENCE).parent_id` | `evidence … parent <id>` | §3. |
| `Evidence.citation = "sig@lo-hi"` | `cite wave <sig> time <lo>-<hi>` | §2. |
| `Claim.scope` / `revision` | `claim … scope <atom> revision <atom>` | |
| `Claim` producer | `claim … producer <atom>` | Kernel `Claim` has no producer field; the workflow that called `conclude()` knows it (`investigate`, `coverage`, `registers`, `identity_sta`). Pass it through or leave it off. |
| `Kernel.facets[ns] = {k: v}` | `ext vendor <ns-vendor> key <ns-key>.<k> value <v>` | §8. |
| `PortableExport.omissions` | `omitted <what> reason <reason> classification <cls>` | §9. |

## 2. Wave window cite (`e-div`)

Today (`bridge._cite_of`) collapses `stall_tb.u_dut.rdata_o@25-35` to `wave … time 25`, and
`tests/test_tof_kernel.py::test_wave_window_cite_exports_as_tof_wave_time` locks that loss.
Flip that test. Emit:

```
evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25-35 note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
```

```python
parsed = parse_cite(ev.citation)  # CiteKind.WAVE, time=25, time_hi=35
EvidenceFact(
    evidence_id=ev.evidence_id,
    provenance=ev.provenance.value,
    cite="",  # emitter rebuilds from the wave fields
    note=ev.note,
    wave_signal=parsed.signal,
    wave_time=parsed.time,
    wave_time_hi=parsed.time_hi,
)
```

Read side (`kernel_from_tapeout`): when `fact.wave_time_hi is not None`, the product cite is
`f"{fact.wave_signal}@{fact.wave_time}-{fact.wave_time_hi}"` (what `parse_wave_window_cite`
and `hops_from_kernel` expect), else keep `f"wave {sig} time {t}"` as today. `time 25` alone
is still valid grammar and still means a point.

## 3. Hop parents (first divergence → source → detection)

`persist_causal_hops` records the chain twice: `put_evidence(hop, parent_id=…)` (event) and a
`derived_from` mapping. TOF carries both as separate facts:

```
evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25-35 note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-wave provenance deterministic_observation cite stall_inject.sv:40 parent e-div note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-det provenance deterministic_observation cite tb.sv:31 parent e-wave note "detection site, not owner"
bind evidence:e-wave -> evidence:e-div relation derived_from exact producer investigate valid_from <rev> evidence e-wave
bind evidence:e-det -> evidence:e-wave relation derived_from exact producer investigate valid_from <rev> evidence e-det
```

Emit: `parent` comes from the evidence event, not from extras:

```python
parents = {e.id: e.parent_id for e in kernel.events if e.kind is EventKind.EVIDENCE}
EvidenceFact(…, parent=parents.get(ev.evidence_id) or None)
```

Read: `kern.put_evidence(Evidence(...), parent_id=fact.parent or "")`. The parent is declared
in the same document, but not necessarily earlier — TOF resolves ids after the body, so put
evidence in document order and let the event carry the id.

The hop claims round-trip through the existing `claim` statement with the new fields:

```
claim ot-hops-h-div subject causal predicate first_divergence value "stall_tb.u_dut.rdata_o@25-35" validity supported scope hop:first_divergence revision ot-hops producer investigate evidence e-div
```

(`ClaimFact(scope=claim.scope or None, revision=claim.revision or None, producer="investigate")`.)

## 4. Deps edges (`tapeout deps` / identity kernel)

One `bind` per `Mapping`, in `sorted(kernel.mappings)` order. From the Ibex identity run:

```
bind rtl:counter_q -> synth:$auto$ff.cc:337:slice$120 relation split_into producer yosys valid_from 8b8ee086aef7 evidence identity-1-yosys-src
bind synth:$auto$ff.cc:337:slice$120 -> synth:_87_ relation aliases producer identity_sta valid_from 8b8ee086aef7 evidence identity-1-netlist-_87_
bind synth:_87_ -> synth:ibex_counter relation member_of exact producer yosys valid_from 8b8ee086aef7 evidence identity-1-netlist-_87_
bind synth:_94_ -> sta:_94_ relation lowered_to producer opensta valid_from 8b8ee086aef7 evidence identity-1-sta
bind synth:ibex_counter -> opendb:ibex_counter relation lowered_to producer openroad valid_from 8b8ee086aef7 evidence identity-1-odb
```

```python
Bind(
    source=_node(m.src),
    target=_node(m.dst),
    relation={"heuristic_match": "heuristically_matches"}.get(m.relation, m.relation),
    trust={"exact": BindTrust.EXACT, "confirmed": BindTrust.CONFIRMED}.get(m.confidence, BindTrust.PROPOSED),
    producer=m.producer or None,
    valid_from=m.valid_from or None,
    valid_until=m.valid_until or None,
    evidence_ids=list(m.evidence_ids),
)
```

`valid_from` today is `Revision.identity()`:
`8b8ee086aef72e0833b7f0493d9d33f1e4d3c8e2|c:0e953e2e05b5|d:|l:nangate45|f:opensta`. It is a
legal TOF atom (the emitter quotes it), but `defines` are joined with `\x1f`, which a human
cannot read in a diff. Two honest options: (a) emit the identity verbatim and accept the
quoted control character; (b) emit `sha256(identity)[:12]` and store the same digest in
`Mapping.valid_from` so `mapping_valid_at` still compares equal. TOF does not decide this; it
stores the atom. The example files use the short revision the doc header uses.

Bind endpoint names keep every character after the first `:` — `$auto$ff.cc:337:slice$120`
survives (test `test_node_kind_open_and_names_keep_yosys_characters`).

The evidence ids named on a bind must be declared in the same document (or listed as
`omitted`). `kernel_to_tapeout` already emits all `kernel.evidence`, so this holds unless
the export was policy-sliced (§9).

## 5. Coverage (`run_coverage`)

One `coverage` row per measured DUT file, uncovered sites as `evidence … parent <cov>`, the
existing per-kind claims with `scope`/`revision`. From the measured PicoRV32 upstream baseline:

```
coverage coverage-1-e-dat tool verilator version 5.050 testbench upstream revision 0836050971b3 file picorv32.v line 167/180 toggle 6933/8630 branch 400/474 expr 656/804 artifact picorv32.v sha256 0836050971b3c6cdd28ac3b1e5719a67fb645161912bef1e472e63995ceb0622 artifact testbench.v sha256 eb32235dabffc2e2c4f6bb631066d96048a0bf80dc0cb57186fd1f7e9e572be4 artifact testbench_cov.cc sha256 c9055c322918cd6d7fdcc0452a012373a4e7234a356ef2fb26274b2ed5c165cc artifact firmware.hex sha256 ef642da74eba8c3a59cb9eb362f769095de804207efca905159a110d458d1161 @ coverage.dat:1
evidence coverage-1-e-uncov-208 provenance deterministic_observation cite picorv32.v:208 parent coverage-1-e-dat note "line-type point(s) count < 1 under upstream"
claim coverage-1-line subject picorv32.v predicate verilator_line_points_hit value 167/180 validity supported scope "testbench=upstream verilator=5.050 annotate_min=1" revision 0836050971b3 producer coverage evidence coverage-1-e-dat evidence coverage-1-e-uncov-208 …
```

Source of each field in `workflows/coverage.py::_put_measured`:

| TOF | Tapeout |
|---|---|
| id | `ev_dat.evidence_id` (`f"{run_id}-e-dat"`) — reuse it so the existing claims' `evidence_ids` resolve unchanged |
| `tool` / `version` | `"verilator"` / `receipt.version` |
| `testbench` | `spec.name` |
| `seed` | `Experiment.seed` (empty today → omit) |
| `revision` | `revision` (`sha256(dut)[:12]`) |
| `file` | `dut_cov.name` |
| metrics | `dut_cov.by_type.items()` → `f"{kind} {hit}/{total}"` |
| `artifact … sha256` | `CoverageReport.artifact_sha256` |
| `@ cite` | `ev_dat.citation` (`coverage.dat:1`) |

Emit `ev_dat` as the `coverage` row and **not** also as an `evidence` row (ids are unique
across `evidence`/`coverage`/`regview`; a duplicate fails the parse). Uncovered rows are
already `Evidence` with `parent_id=ev_dat.evidence_id`; §3 carries the parent. The
`omitted_uncovered` count (`cites.omitted`, e.g. 21 of 37) has no single-id form; emit one
`omitted evidence:<run_id>-e-uncov-<line> reason context_budget` per dropped line if the
line numbers are known, else put the count in the `coverage` row's facet (§8).

Read side: `CoverageFact` → `Evidence(evidence_id=cov.coverage_id, citation=str(cov.source),
extras={"tool": …, "verilator": cov.version, "testbench": …, "revision": …, **{f"{m.kind}": f"{m.hit}/{m.total}"}})`
so `conclude()`'s `resolve_all` still sees a `path:line` cite.

## 6. Register / firmware use site (`run_registers`)

```
regview e-rdl-ctrl view rdl golden register SHA256_CTRL field INIT offset 0x00000010 bit 0 @ sha256_reg.rdl:95 @ sha256_reg.rdl:77
regview e-syn-ctrl view header register SHA256_CTRL field INIT offset 0x00000014 bit 1 @ sha256_regs_mismatch.h:5 @ sha256_regs_mismatch.h:6
regview e-fw-ctrl view firmware register SHA256_CTRL field INIT offset 0x00000014 bit 1 access write @ sha256_fw.c:12
bind rdl:SHA256_CTRL -> firmware:SHA256_CTRL relation heuristically_matches proposed producer firmware evidence e-rdl-ctrl evidence e-fw-ctrl
claim c-reg-mismatch subject SHA256_CTRL predicate offset_and_lsb_match_golden_rdl value false validity refuted revision b925e684da82 producer registers evidence e-rdl-ctrl evidence e-syn-ctrl evidence e-fw-ctrl
```

Source of each field: `RegisterDef.name/offset/line`, `FieldDef.name/lsb/line` from
`adapters/systemrdl.py`; `view` is the `_put_view` prefix (`rdl`, `header`, `synthetic`,
`firmware`) — `synthetic` is a fixture label, use `header` and keep SYNTHETIC in the note or
a facet; `golden` only on the RDL row; `access write` when the firmware site is a store
(`parse_firmware_c` keeps the store line, `sha256_fw.c:12`). Reuse the existing evidence
ids (`e-rdl-ctrl`, `e-syn-ctrl`, `e-fw-ctrl`) as regview ids so `c-reg-mismatch` resolves;
do not also emit them as `evidence`.

Today the kernel stores these as `Evidence(note="SHA256_CTRL @0x10")` — the offset and bit
live in prose. The `regview` row is where they become typed. Read side: `RegisterViewFact` →
`Evidence(citation=str(fact.sources[0]), extras={"view", "register", "field", "offset", "bit", "access", "golden"})`.

## 7. Id resolution — what the emitter must guarantee

TOF rejects a document where `claim … evidence X`, `bind … evidence X`, or
`evidence … parent X` names an `X` that is neither declared (`evidence`/`coverage`/`regview`)
nor listed as `omitted evidence:X …`. `kernel_to_tapeout` emits every kernel evidence, so the
only way to trip this is a policy slice (§9) or a claim whose `evidence_ids` point outside the
kernel. Both are bugs worth surfacing, which is why the parse fails instead of guessing.

## 8. Facets

`Kernel.facets["verilator.coverage"] = {"testbench": "upstream", "all.line": "167/180", …}`
becomes one `ext` per payload entry, on `fail` documents too:

```
ext vendor verilator key coverage.testbench value upstream
ext vendor verilator key coverage.all.line value 167/180
```

`vendor` is the namespace's first segment (must be an identifier), `key` is the rest of the
namespace joined with the payload key. Read side: group by vendor + first key segment. Unknown
vendors/keys round-trip untouched (test `test_unknown_facet_survives_roundtrip_in_fail_document`).

## 9. Omissions

`PortableExport.omissions` (`ExportOmission(what="evidence:e-r", reason="policy", classification="restricted")`)
becomes:

```
omitted evidence:e-r reason policy classification restricted
```

Emit these whenever `max_classification` sliced anything, so a claim that survived the slice
but cites sliced evidence still parses (its evidence id resolves to the `omitted` row) and
the reader sees the cut. `tests/test_classification_002.py` currently asserts only that
`claim c-r` is absent from `text_cut`; add `omitted evidence:e-r` / `omitted claim:c-r` to
the expectation.

## 10. Tapeout tests that need to change

- `tests/test_tof_kernel.py::test_wave_window_cite_exports_as_tof_wave_time` — asserts
  `"rdata_o@25-35" not in text` and `time 25`; after §2 it should assert
  `cite wave stall_tb.u_dut.rdata_o time 25-35` and that the loaded citation is
  `stall_tb.u_dut.rdata_o@25-35`.
- `tests/test_tof_kernel.py::test_kernel_to_tapeout_roundtrip_claim_bind` — add relation /
  producer / valid_from assertions on `loaded.mappings`.
- Add a round trip of `/tmp`-style identity kernel through `to_tapeout` / `from_tapeout`
  (it crashes today, §0).
- `src/tapeout/tof/query.py:44` — read `doc.revision`, not `"r0"`.

## 11. Compatibility

The pre-change bridge output (`fail … stage sim tool verilator`, untyped `bind`, `wave … time 25`)
still parses and is a canonical fixed point; TOF locks this in
`test_pre_window_bridge_output_still_parses_unchanged`. New fields are optional, so the
bridge can adopt them one statement at a time.

## 11. Simulation-debug evidence statements (2026-12-01)

`design`, `run`, `diverge`, `trace`, `driver`, `noload`, `xclass`, `memread`, `memwrite`, `sdfcheck`, `sdfarc`,
`query`, and `measure` are additive in `tapeout 1` (spec: `docs/format.md`, *Simulation-Debug Evidence*). Every
document the bridge emits today parses and emits byte-identically, so `src/tapeout/tof/bridge.py` needs no change
to keep working. `TapeoutDocument` gained list fields with empty defaults (`runs`, `drivers`, ...), `WaveSample`
and `EvidenceFact` gained optional `run`/`phase`, and `Bind` gained optional `method`/`run`/`observed`/`ambiguous`;
none of them is required on construction.

When the bridge adopts them: analysis-row ids are evidence ids (a `claim ... evidence <driver-id>` resolves), `run`
ids are not; a hop chain is `driver ... parent <trace-or-previous-hop>`; wave cites can carry `phase pre` and
`run <id>`. Build rows through the models (they validate row-local rules) and call `tof.validate_document(doc)` to
run the rules that span rows before writing.
