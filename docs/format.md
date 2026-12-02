# Tapeout Object Format Specification

Version: 1

## Overview

A `.tapeout` file is a line-oriented, plain-text representation of hardware integration
data. It normalizes registers, ports, interrupts, firmware defines, protocol maps, and
review findings into a single flat format suitable for version control, LLM consumption,
and machine parsing.

The format is defined by the EBNF grammar at `tof/grammar.ebnf`. This document provides
a human-readable specification of the same rules.

## Design Rules

These are deliberate. Do not "optimize" them away.

- One fact per line. The only nesting is `field` under `register` (two-space indent),
  `enum` under `field` (four-space indent), and the two-space child rows of the
  simulation-debug statements (`input`/`guard` under `driver`, `candidate` under `trace`,
  `guard` under `noload`, `only` under `diverge`, `witness` under `xclass`,
  `match`/`transition`/`violation`/`pending` under `query`, `ambiguous` under `bind`).
  A child row is one fact that only means something relative to its parent, the same
  reason `field` sits under `register`.
- Full keywords, never dictionary codes. Tokenizers price `register` and `R` the same;
  abbreviations only cost readability.
- Optional attributes are keyword-prefixed, so a statement can omit any of them without
  positional ambiguity.
- Hardware values (offsets, resets, masks, bases) are `0x` hex. Counts, indices, and sim
  times are decimal.
- Cross-artifact relationships are explicit `bind` statements with a trust tier.
- Unknown keywords fail the parse. A reader never silently skips a statement.
- The hand-written recursive-descent parser in `tof/parser.py` is the implementation; the
  grammar is the contract. Where they disagree, one of them is a bug.

## Document Structure

Every `.tapeout` file begins with a header:

```
tapeout <version>
<subject>
```

Where `<version>` is currently `1` and `<subject>` is one of:
- `ip <name> [revision <rev>] [top <module>]`
- `soc [<name>]`
- `fail <test.name> [revision <atom>] [seed <atom>] [stage compile|elab|sim] [tool <atom>]`

`revision` is the engineering revision every fact in the document is scoped to. A measurement
without a revision is not a valid claim about a design.

After the header, an `ip` or `soc` body is any number of statements, blank lines, or comments. A `fail` body is only `event`, `wave`, `ticket`, `cluster`, `file`, `fileset`, `ext`, `finding`, `bind`, `claim`, `evidence`, `coverage`, `regview`, `omitted`, the simulation-debug statements (`design`, `run`, `diverge`, `trace`, `driver`, `noload`, `xclass`, `memread`, `memwrite`, `sdfcheck`, `sdfarc`, `query`, `measure`), comments, or blanks — not `register` or other IP/SoC facts. `design`, `run`, and `measure` are also valid in `ip` and `soc` bodies.

## Comments and Blank Lines

Lines beginning with `#` (optionally preceded by whitespace) are comments.
Blank lines are ignored. Both may appear anywhere in the body.

## Value Types

| Type | Syntax | Examples |
|------|--------|----------|
| Integer | Decimal digits, or `0x` prefix | `32`, `0x1f` |
| Hex number | `0x` followed by hex digits | `0x00000010` |
| Float | Digits with `.` or `e`/`E` | `1.5`, `3e8` |
| String | Double-quoted, with escapes | `"hello world"`, `"line\n"` |
| Identifier | Letter or `_`, then letters, digits, `_`, `$` | `clk_i`, `dma_regs` |
| Atom | Bareword (no whitespace, no `"`) or quoted string | `axi4_lite`, `"AXI4-Lite"` |
| Id (`ref_id`) | Bareword; opaque object id, never quoted | `c1`, `e-wave`, `_87_` |
| Bitrange | `[msb:lsb]` | `[31:0]`, `[7:4]` |
| Time span | `<t>` or `<lo>-<hi>` decimal, `lo <= hi` | `75000`, `25-35` |
| Metric | `<hit>/<total>` decimal, `hit <= total` | `167/180` |
| Digest | `sha256` followed by 64 hex digits | `sha256 0836…0622` |
| Tick | Decimal raw timestamp in the run's `timescale` units, never a cycle index | `65000` |
| Phase | `at` (sampled at the tick) or `pre` (strictly before the edge at the tick) | `pre` |
| Four-state value | `0`/`1`/`x`/`z`, MSB first, one character per bit; or `missing` | `0101`, `xz10`, `missing` |
| Slice | `slice [msb:lsb]`, `msb >= lsb` | `slice [7:4]` |
| Decimal | Signed decimal, optional fraction and exponent; no leading zeros, no `+` | `-0.04`, `1.25e-07` |

### Escape Sequences (in quoted strings)

| Escape | Meaning |
|--------|---------|
| `\\` | Literal backslash |
| `\"` | Literal double quote |
| `\n` | Newline |
| `\t` | Tab |

## Source Provenance

Any statement may end with a source annotation:

```
@ <path>[:<line>]
```

The path may be a bareword or a quoted string (required if the path contains `:`).
When a line is present it must be `>= 1`. Line `0` is invalid.
Line-less `@ path` is allowed on declarations (port, register). Evidence-bearing
`event` and `finding` sources require `@ path:line` (`event` always carries one).
If a `ticket` carries `@`, it must be `@ path:line`. Line-less `@ sim.log` on a
ticket is not a cite and fails. A `file sim.log fileset fail` row is file
membership, not a log cite.
Multiple `@` annotations may trail a finding statement. Mixed lined + line-less finding sources fail.

## Statement Types

### IP Interface Facts

#### bus

```
bus <name> protocol <protocol> <slave|master|system> [base <hex>] [size <hex>] [@ source]
```

Declares a named bus interface. Protocol is an atom (`axi4_lite`, `apb`, `"AXI4-Lite"`), not a VLNV 4-tuple. Names that are not grammar identifiers (hyphens, dots) are quoted.
Direction indicates the IP's role: `slave` (responds to requests), `master` (initiates requests),
or `system` (clock/reset infrastructure). Base and size are the address window for slave interfaces.
Ports belonging to this bus reference it via the `bus` attribute.

#### port

```
port <name> <direction> [<bitrange>] [bus <bus_name>] [role <logical>] [interface <type>[.<modport>]] [unresolved] [@ source]
```

Direction is one of: `input`, `output`, `inout`.
Bitrange gives the vector width (omitted for single-bit ports).
`bus` names which bus interface this port belongs to (must match a declared `bus` statement).
`role` names the logical protocol signal this port maps to (for example `AWVALID`).
`interface` names a SystemVerilog interface type, with an optional `.modport` suffix:
`port foo input interface axi_if.master`.
`unresolved` marks ports whose width could not be statically evaluated.

#### register

```
register <name> offset <hex> [width <int>] [reset <hex>] [count <int>] [stride <int>] [block <name>] [owner <name>] [@ source]
```

Width defaults to 32. The reset value is the composed word (recomputed from fields).
Block gives the address-block path for qualified naming.
`count` and `stride` represent register arrays (multiregisters): `count` is the number of
elements, `stride` is the byte distance between consecutive elements. For example,
`count 16 stride 4` means elements at offset+0, offset+4, ..., offset+60.

#### field

```
  field <name> <bitrange> [reset <hex>] [sw <access>] [hw <access>] [alias_of <dotted.name>] [broadcast_to <dotted.name>] [@ source]
```

Must be indented exactly two spaces and must follow a `register` statement.
Access is one of: `rw`, `r`, `w`, `rw1c`, `rw1s`, `rw0c`, `na`.
`alias_of` records that this field is the same bits as another field.
`broadcast_to` records that a write here also writes the named field.

#### enum

```
    enum <name> <hex_value> ["description"] [usage <read|write|read_write>] [@ source]
```

Must be indented exactly four spaces and must follow a `field` statement.
Declares a named value within the field (state machine states, mode selectors, etc).
The description is an optional quoted string explaining the value's meaning.
`usage` is optional and records whether the name applies on read, write, or both.

Example:
```
register STATUS offset 0x04
  field STATE [3:0] reset 0x0 sw r
    enum IDLE 0x0 "DMA is idle"
    enum RUNNING 0x1 "Transfer in progress"
    enum DONE 0x2 "Transfer complete"
    enum ERROR 0x3 "Error occurred"
```

#### interrupt

```
interrupt <name> [width <int>] [dest <name>] [irq <int>] [@ source]
```

Only valid in `ip` documents.

#### clock

```
clock <name> [@ source]
```

Only valid in `ip` documents.

#### reset

```
reset <name> polarity <active_low|active_high> [@ source]
```

Valid in both `ip` (IP resets) and `soc` (wrapper resets) documents.

#### param

```
param <name> [value <atom>] [@ source]
```

Only valid in `ip` documents. Value type is preserved through round-trip
(integers stay integers, strings stay strings, floats stay floats).

#### instance

```
instance <inst_name> of <module_name> [override <key> <value>]... [style <style>] [@ source]
```

In an `ip` document, represents a sub-module instantiation with optional parameter overrides.
In a `soc` document, represents a wrapper instantiation with optional connection style
(`named`, `positional`, `wildcard`, `empty`).

#### module

```
module <name> [ports <int>] [registers <int>] [interrupts <int>] [@ source]
```

Informational summary line. The authoritative facts are individual statements.

#### protocol

```
protocol <name> [@ source]
```

Names a bus protocol. Logical signals belonging to it are listed with `signal`.

#### signal

```
signal <name> protocol <protocol> [on <slave|master|system> <input|output|inout>]... [width <int>] [required|optional] [@ source]
```

A logical protocol signal and its direction on each bus role. Example:

```
protocol axi4_lite
signal AWVALID protocol axi4_lite on master output on slave input required
port awvalid_i input bus axi_s role AWVALID
```

The `role` on `port` is the physical map.

#### block

```
block <dotted.name> [base <hex>] [size <hex>] [width <int>] [region <name>] [@ source]
```

A named address window. Nesting is a dotted name (`dma_regs.csr`).

#### fileset

```
fileset <name> [view <atom>] [language <atom>] [@ source]
```

A named group of source files for one view (for example `synthesis` or `dv`).

#### file

```
file <path> fileset <name> [@ source]
```

A file that belongs to a fileset. Path may be a bareword or a quoted string.

#### clockdom

```
clockdom <clock> signals <name,name,...> [module <name>] [@ source]
```

Signals that share a clock. The statement name is the clock.

#### timing

```
timing port <name> clock <name> delay <int> [edge <rise|fall>] [kind <min|max>] [@ source]
```

Port delay as a **percent of the named clock's cycle** (integer 0–100). Values outside 0–100 fail the parse.

#### mode

```
mode <name> [when field:<dotted.name> = <hex>] [@ source]
```

A named operating mode. The optional `when` clause is a single equality `field:NAME = 0xNN`.
A second `when` on the same line fails.

#### access

```
access field:<dotted.name> sw <access> [mode <name>] [@ source]
```

Software access for a field, optionally under a named mode.

#### alias

```
alias field:<dotted.name> of field:<dotted.name> [@ source]
```

Field identity: the first field is the same bits as the second. The parser also appends
a `confirmed` `bind field:A -> field:B` so the graph has one relationship type, and sets
`Field.alias_of` when the field is present in the document.

#### ext

```
ext vendor <name> key <dotted.name> value <atom> [@ source]
```

A typed vendor key/value — the namespaced facet. Unknown vendors and keys parse and emit
unchanged, on `ip`, `soc`, and `fail` documents alike. A facet namespace `vendor.key` with a
payload `{k: v}` is one `ext` per payload entry: `ext vendor verilator key coverage.testbench value upstream`.

### SoC Integration Facts

#### connection

```
connection <instance>.<port> -> <net> [@ source]
```

Only valid in `soc` documents. Describes a named port connection in a wrapper instantiation.

#### define

```
define <name> value <atom> [@ source]
```

A firmware `#define` with its evaluated value.

#### assertion

```
assertion <name> [signals <comma-list>] [expects <k=v,k=v>] [@ source]
```

A DV assertion reference with its referenced signals and expected values.

#### irqmap

```
irqmap <signal> irq <int> [@ source]
```

An interrupt routing entry mapping a signal to a CPU IRQ number.

#### region

```
region <name> base <hex> size <hex> [owner <name>] [@ source]
```

An address region in the SoC memory map.

#### vplan

```
vplan <id> <description> [signals <comma-list>] [registers <comma-list>] [@ source]
```

A verification plan item.

### Fail / Sim Ticket Facts

A `fail` subject is a sim (or compile/elab) ticket. Its body is `event`, `wave`,
`ticket`, `cluster`, `file`, `fileset`, `ext`, `finding`, `bind`, `claim`, `evidence`,
`coverage`, `regview`, and `omitted` only (plus comments and blanks). It reuses `file`,
`ext`, and `finding`.
`emit_fail(snapshot)` renders the fail snapshot alone (header, `event`, `wave`, `fileset`,
`file`, `ext`, `ticket`, `cluster`). `emit_document(doc)` is the canonical form and appends
`bind`, `claim`, `evidence`, `coverage`, `regview`, `omitted`, and `finding` after it.

#### event

```
event <error|fatal|warning> [time <int>] [component <atom>] [tag <atom>] [expected <atom>] [actual <atom>] [message <quoted-or-atom>] @ path:line
```

`@ path:line` is required. Line-less `@` is not an event cite. `time` is decimal sim time. `expected` / `actual` that are hardware values use `0x` hex.

#### wave

```
wave <dotted.signal> time <int> value <atom> [run <id>] [phase at|pre] [@ source]
```

`value` is hex for hardware (`0x00ff`). Signal is the hierarchical name as the waveform names it (`dut.result_o`); quote it only when it holds whitespace or `"`.
`run` names the capture the sample came from (it must resolve, see *Id resolution*); `phase pre` means the value
strictly before the edge at `time`. Both are optional so documents written before `run` existed keep their meaning.

#### ticket

```
ticket blame <rtl|tb|env|insufficient_evidence> [confidence <float>] [owner design|dv|infra] [cluster <atom>] [summary <quoted-string>] [@ path:line]
```

`summary` is an optional quoted fact string (what failed). Omit `confidence` and `owner` when they are not known. Do not invent them.
A trailing `@` is optional; when present it must include a line `>= 1`. `@ sim.log` without a line fails.
Detector `component` names and UVM/scoreboard words do not select `blame tb`. Ticket blame is optional metadata; it does not ground a conclusion. A ticket without `claim` + `evidence` cannot emit `validity supported`.

#### cluster

```
cluster <id> [count <int>] [signature <quoted-or-atom>] [@ source]
```

### Cross-Artifact Relationships

#### bind

```
bind <node_ref> -> <node_ref> [relation <relation>] [value <hex>] [confidence <float>] [exact|confirmed|proposed] [producer <atom>] [valid_from <atom>] [valid_until <atom>] [method name|metadata|fingerprint|explicit] [run <id>] [observed <lo>-<hi>] [evidence <id>]... [@ source]
  ambiguous <node_ref> [confidence <float>]
```

A `node_ref` has the form `<kind>:<id>`. The id is everything after the first `:` (a bareword such as `dma_regs.CONTROL.EN`, `e-wave`, `_87_`, or a Yosys name like `$auto$ff.cc:337:slice$120`).
The kind is any identifier: it names the view or stage the object lives in, and a new tool view
must not need a grammar change. Well-known kinds (`NodeKind` in `tof/models.py`):
`register`, `field`, `port`, `interrupt`, `reset`, `clock`, `param`, `define`,
`assertion`, `region`, `wrapper`, `vplan`, `signal`, `bus`, `protocol`, `mode`,
`fileset`, `block`, `file`, `claim`, `evidence`, `attempt`, `event`, `wave`,
`ticket`, `cluster`, `focus`, `object`, `rtl`, `source`, `synth`, `sta`, `opendb`,
`rdl`, `header`, `ipxact`, `firmware`, `coverage`, `regview`, `log`, `report`, `testbench`.

Bind is the only relationship verb. Bus-to-bus links are `bind bus:a -> bus:b`.
There is no `connect` statement and no separate `mapping` statement.

`relation` types the edge. The vocabulary is closed (`exact`, `derived_from`, `lowered_to`,
`split_into`, `merged_from`, `replicated_as`, `optimized_into`, `aliases`,
`heuristically_matches`, `member_of`); an unknown relation fails the parse. A bind without
`relation` is an untyped association from the IP-review era (field ↔ firmware define).
One-to-many and many-to-one transformations are many binds, one per pair:

```
bind rtl:counter_q -> synth:$auto$ff.cc:337:slice$120 relation split_into producer yosys valid_from 8b8ee086aef7 evidence e-yosys-src
bind synth:$auto$ff.cc:337:slice$120 -> synth:_87_ relation aliases producer identity_sta valid_from 8b8ee086aef7 evidence e-netlist-87
bind synth:_94_ -> sta:_94_ relation lowered_to producer opensta valid_from 8b8ee086aef7 evidence e-sta
bind evidence:e-wave -> evidence:e-div relation derived_from exact producer investigate valid_from b16f2be75d2f evidence e-wave
```

`producer` is the tool or workflow that asserted the edge. `valid_from` / `valid_until` are
revision identities that bound when the edge held; a reader that knows the current revision
can answer supported / stale / unknown from them. `evidence` ids point at the observation
the edge rests on and must resolve (see *Id resolution*).

Trust tiers (epistemic status):
- `exact` — the same object by construction (deterministic identity)
- `confirmed` — deterministic structural evidence, non-identity (default; not emitted)
- `proposed` — AI or heuristic output, requires human review

##### Cross-representation mapping (RTL flop ↔ gate flop)

A mapping between representations is a `bind` with a `method`; there is no separate mapping statement, and it uses
the same relation vocabulary and trust tiers as every other bind.

| Field | Meaning |
|---|---|
| `method` | How the pair was matched: `name` (hierarchical name), `metadata` (tool-emitted source/debug attributes), `fingerprint` (matching value traces), `explicit` (a human or tool mapping file) |
| `run` | The run the mapping was observed in |
| `observed lo-hi` | Tick interval over which the mapping was checked |
| `ambiguous` rows | Other targets still in contention, each with an optional confidence |

Rules: `method` requires `relation`; on a bind with `method`, `confidence` must lie in [0,1]; `observed` requires
`run`; a bind with `ambiguous` rows is unresolved and must be `proposed`; a candidate may not repeat the bind target
or another candidate. A bind without `method` keeps its old, unchecked `confidence` (and its old `:g` spelling) so
existing documents still parse and emit the same bytes; mapping and candidate confidences are written as the
shortest text that reads back as the same number (`0.123456789` stays `0.123456789`). Two binds that differ only in
`method`, `run`, `observed`, or their `ambiguous` rows are kept as two facts.

```
bind rtl:core.q -> gate:core.q_reg relation heuristically_matches confidence 0.8 proposed producer mapper method fingerprint run ra observed 0-1000 evidence e-fp
  ambiguous gate:core.q_reg_dup confidence 0.15
```

### Review Results

#### finding

```
finding <rule_id> <severity> <"title"> [before <v>] [after <v>] [register <name>] [field <name>] [port <name>] [reset_sig <name>] [candidate_reset_sig <name>] [offset <hex>] [offset_after <hex>] [confidence <float>] [reasons <comma-list>] [desc <"text">] [@ source]...
```

Severity: `blocking`, `warning`, `info`.
Title must be a quoted string.
Multiple source annotations are permitted. Every `@` on a finding must include a line `>= 1`.

#### claim / evidence

```
claim <id> subject <atom> predicate <atom> value <atom> validity <token> [ownership <atom>] [scope <atom>] [revision <atom>] [producer <atom>] [evidence <id>]... [@ source]
evidence <id> provenance <token> cite <path:line | wave <signal> time <t> [phase at|pre] | wave <signal> time <lo>-<hi>> [run <id>] [parent <id>] [note <"text">]
```

`provenance` tokens follow W3C PROV's split between an observed entity and the activity or agent that produced it
(https://www.w3.org/TR/prov-o/); TOF keeps them as a closed token set rather than PROV-O triples. `run` names the
capture a wave cite reads; `phase` applies to a point cite only.

`validity` and `provenance` tokens are closed sets (see `tof/grammar.ebnf`). `validity supported` and `refuted` require at least one `evidence` id. A ticket is not evidence. A wave cite is never `artifact=signal, line=time`.
Claim and evidence ids are barewords (`c1`, `e-wave`); they are never quoted.

`scope` is the domain scope needed to read the value (corner, testbench, mode, hop role).
`revision` is the engineering revision the claim is about. `producer` is the tool, workflow,
or human that asserted it. The claim's `evidence` list is its derivation: the claim is
derived from those observations.

A wave cite names a signal at one time (`time 75000`) or over a closed window on the run's
time base (`time 25-35`, `lo <= hi`). `35-25` is malformed, not a reversed window. The window
form exists so a first-divergence interval round-trips without collapsing to its start time.

`parent` links a hop to the evidence it was reached from. The first divergence has no parent;
the source site names the divergence; the detection site names the source:

```
evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25-35 note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-wave provenance deterministic_observation cite stall_inject.sv:40 parent e-div
evidence e-det provenance deterministic_observation cite tb.sv:31 parent e-wave note "detection site, not owner"
```

An evidence row may name only one parent and cannot be its own parent.

#### Id resolution

Every evidence reference — `claim ... evidence <id>`, `bind ... evidence <id>`,
`evidence ... parent <id>`, `driver ... parent <id>` — must land on an evidence id declared
in the same document, or on an `omitted <kind>:<id>` row of an evidence kind. Evidence kinds are
`evidence`, `coverage`, `regview`, and every simulation-debug analysis row (`diverge`, `trace`,
`driver`, `noload`, `xclass`, `memread`, `memwrite`, `sdfcheck`, `sdfarc`, `query`, `measure`).
Typed references accept only their own kind: `run <id>` (and `diverge a`/`b`) a `run`,
`run ... design <id>` a `design`, `memwrite ... read <id>` a `memread`, `noload ... site <id>` a
`driver` or `evidence`. A `run` or `design` id is context, not evidence: a claim cannot cite it.
Otherwise the parse fails naming the referrer, the expected kind, the id, and — when the id exists
with another kind — the line that declares it. Declaration order does not matter. Ids are unique
across every declared kind; claim ids are unique among claims. A duplicate fails the parse.

#### coverage

```
coverage <id> tool <atom> [version <atom>] [testbench <atom>] [seed <atom>] [revision <atom>] file <path> [<kind> <hit>/<total>]... [artifact <path> sha256 <digest>]... @ <db>:<line>
```

A scoped coverage observation. It is evidence, not a parallel ontology: its id is referenced
from `claim ... evidence <id>` and from `evidence ... parent <id>` exactly like an `evidence`
id. Each metric is `<kind> <hit>/<total>` for the named file; kind is an identifier and
tool-defined (`line`, `toggle`, `branch`, `expr`, UCIS kinds such as `assertion`). A kind
may appear once. `artifact ... sha256 ...` pins the inputs that produced the run. The trailing
cite is the coverage database the numbers were read from. Uncovered sites are ordinary
`evidence ... cite <file>:<line> parent <coverage-id>` rows:

```
coverage cov-up tool verilator version 5.050 testbench testbench.v revision 0836050971b3 file picorv32.v line 167/180 toggle 6933/8630 artifact picorv32.v sha256 0836050971b3c6cdd28ac3b1e5719a67fb645161912bef1e472e63995ceb0622 @ coverage.dat:1
evidence cov-up-uncov-208 provenance deterministic_observation cite picorv32.v:208 parent cov-up
claim cov-up-line subject picorv32.v predicate verilator_line_points_hit value 167/180 validity supported scope "testbench=upstream verilator=5.050 annotate_min=1" revision 0836050971b3 producer coverage evidence cov-up
```

Coverage is evidence about exercised behaviour, not proof the specification is right.

#### regview

```
regview <id> view <identifier> [golden] register <atom> [field <atom>] offset <hex> [bit <int>] [access read|write|read_write] @ path:line [@ path:line]...
```

A register as one artifact view sees it. `view` names the artifact class (`rdl`, `header`,
`ipxact`, `firmware`, `rtl`). `golden` marks the authoritative source view; a generated
header is never assumed golden. `bit` is the field's lsb inside the register. `access` is the
observed use at that site (a firmware store is `write`). One or more `@ path:line` cites: the
register line and the field line may differ in the source. Match or mismatch is a plain
`claim` over two regview ids, and the typed link between them is a `bind ... relation`:

```
regview e-rdl-ctrl view rdl golden register SHA256_CTRL field INIT offset 0x00000010 bit 0 @ sha256_reg.rdl:95 @ sha256_reg.rdl:77
regview e-fw-ctrl view firmware register SHA256_CTRL field INIT offset 0x00000014 bit 1 access write @ sha256_fw.c:12
bind rdl:SHA256_CTRL -> firmware:SHA256_CTRL relation heuristically_matches proposed producer firmware evidence e-rdl-ctrl evidence e-fw-ctrl
claim c-reg-mismatch subject SHA256_CTRL predicate offset_and_lsb_match_golden_rdl value false validity refuted evidence e-rdl-ctrl evidence e-fw-ctrl
```

#### omitted

```
omitted <node_ref> reason <atom> [classification <atom>]
```

The manifest row for material a filtered export left out (policy ceiling, context budget,
unavailable adapter). A claim, bind, or parent may reference an omitted evidence id; the
reader sees that the id exists and why it is absent. Not retrieved never looks like does
not exist.

```
omitted evidence:e-log reason policy classification restricted
```

### Simulation-Debug Evidence

These statements carry what a causal debugging engine observes about a failing simulation: which assignment
explains a value, how a trace walked back from a symptom, why a register did not load, where two runs first
differ, whether an X is real, which writes built a memory read, what the SDF timing checks saw, how RTL and gate
flops map, what a temporal query matched, and analog or physical measurements. TOF carries and checks these rows;
it does not read waveforms, elaborate RTL, or run any analysis. The native capture stays the authority, and every
row points back at it through its `run`.

All of them are additive in `tapeout 1`: a document without them parses and emits exactly as before.

#### Conventions shared by every row

- **Fixed field order.** Optional fields appear in the order the grammar lists them. A repeated or out-of-order
  field fails (`driver attribute 'signal' is repeated or out of order`), so one fact has one spelling.
- **Ticks, phases, runs.** A tick is a raw timestamp in the run's `timescale` units, never a cycle index. `phase pre`
  is the value strictly before the edge at that tick and orders before `phase at` at the same tick. Every
  time-scoped row names its `run`. When the run declares a `window`, every tick and span of the row lies inside
  it (`driver d1 tick 1001 lies outside run ra window 0-1000`); a run without a `window` bounds nothing.
- **Values.** Four-state, MSB first, one character per bit (`0 1 x z`, lowercase). `missing` means the capture had
  no sample; it is never written as `x`. When a `slice [msb:lsb]` is present the value is exactly that wide.
- **Child rows** are indented exactly two spaces and attach to the statement directly above (comments and blank
  lines may sit between). Any other statement closes the parent.
- **Cites.** At most one trailing `@ path:line` per row or child row; a line-less `@` fails.
- **Completeness.** Every analysis row may end with `status ok|partial|unsupported`, `reason <atom>`, and
  `truncated <total>`. An absent `status` means the producer did not report completeness; it is never read as ok.
  `partial` and `unsupported` require a `reason`. `truncated <total>` requires `status partial` and says the
  listed child rows are a prefix of `total` (so `total` must exceed the rows listed). Policy or budget omissions of
  whole rows remain `omitted <kind>:<id>` rows.
- **Unknown is not false.** Tri-state facts (`truth unknown`, `class unknown`, `uncertain`, `alias`) are written
  when known and left out when not reported; leaving one out never means `false`.
- **Ids.** Every row's id is declared like an `evidence` id (unique across the document). Analysis-row ids are
  evidence: `claim ... evidence drv-507` works. `run` and `design` ids are context and only resolve typed refs.

#### design

```
design <id> view rtl|netlist top <identifier> artifact <path> sha256 <hex> [artifact ...]... [define NAME[=VALUE]]... [incdir <path>]... [celllib <path> sha256 <hex>]... [@ path:line]
```

| Field | Required | Meaning |
|---|---|---|
| `view` | yes | `rtl` or gate-level `netlist` |
| `top` | yes | Elaborated top module |
| `artifact` | ≥ 1 | Source files, each pinned by sha256 |
| `define`, `incdir` | no | Preprocessor defines and include directories, in command order |
| `celllib` | netlist: ≥ 1 | Cell library models, pinned by sha256 |

Rules: at least one `artifact`; `view netlist` requires a `celllib`; `define` is `NAME` or `NAME=VALUE`.

```
design d-broken view rtl top axis_fifo artifact rtl/axis_fifo.v sha256 7d1ea178349654c92f2ac4823620004abe067b37f9fbd09fcff97fe00db6e19c
```

#### run

```
run <id> capture <path> sha256 <hex> format vcd|fst|ghw timescale <1|10|100><s|ms|us|ns|ps|fs> [window <lo>-<hi>] [scope <signal>] [simulator <atom>] [version <atom>] [seed <atom>] [design <id>] [@ path:line]
```

| Field | Required | Meaning |
|---|---|---|
| `capture ... sha256` | yes | The waveform file and its digest. TOF references it; it never embeds it |
| `format` | yes | `vcd` (IEEE 1364-2005 §18, https://standards.ieee.org/ieee/1364/3641/), `fst` or `ghw` (GTKWave formats, https://gtkwave.sourceforge.net/) |
| `timescale` | yes | The tick unit, spelled as a `$timescale` value without the space |
| `window` | no | The capture's own time bounds, in ticks |
| `scope` | no | Hierarchy prefix the capture was dumped from |
| `simulator`, `version`, `seed` | no | What produced the capture |
| `design` | no | The `design` row the run elaborated |

Rules: `version` requires `simulator`; `window` is `lo <= hi`; `design` must resolve. A document may hold any
number of runs; two runs are how an A/B comparison is written.

```
run r-broken capture broken.vcd sha256 <64 hex> format vcd timescale 1ps window 0-150000 scope tb design d-broken
```

#### diverge

```
diverge <id> a <run> b <run> align tick|handshake [signal <sig>] [slice [m:l]] [tick <t>] [a_tick <t>] [b_tick <t>] [transfer <n>] [a_events <n>] [b_events <n>] [a_value <v>] [b_value <v>] result differs|identical|partial [window <lo>-<hi>] a_bounds <lo>-<hi> b_bounds <lo>-<hi> signal_count <n> [status ...] [reason ...] [truncated ...]
  only a|b <sig>
```

| Field | Meaning |
|---|---|
| `a`, `b` | The two runs compared |
| `align tick` | Compare at equal ticks; `tick` is the first divergent tick, `window` the compared span |
| `align handshake` | Compare the n-th transfer of each run; `a_tick`/`b_tick` are where transfer `transfer` (0-based) happened; `a_events`/`b_events` count each run's transfers |
| `a_value`, `b_value` | The divergent values (`missing` when one run has no sample) |
| `result` | `differs` (first divergence found), `identical` (none, full coverage), `partial` (none found, coverage incomplete) |
| `a_bounds`, `b_bounds`, `signal_count` | Coverage: each capture's compared bounds and the number of signals compared |
| `only` rows | Signals present in only one run |

Rules: `a != b`. `differs` requires `signal`, `a_value`, `b_value`, and `a_value != b_value`; `identical` and
`partial` forbid ticks and values; `partial` requires `reason`. `align tick` requires `window` inside both bounds
and forbids the handshake fields; `differs` then requires `tick` inside `window`. `align handshake` forbids
`tick` and `window`, requires `a_events`/`b_events`, and for `differs` requires `a_tick`/`b_tick` inside their
bounds and `transfer` below the larger event count. `identical` is valid only with full coverage: no `only`
rows, status not `partial`/`unsupported`, and `window == a_bounds == b_bounds` (tick) or
`a_events == b_events` (handshake). `signal_count >= 1`.

```
diverge dv-tvalid a r-broken b r-fixed align tick signal tb.dut.m_axis_tvalid tick 65000 a_value 0 b_value 1 result differs window 0-150000 a_bounds 0-150000 b_bounds 0-150000 signal_count 1
```

#### trace

```
trace <id> run <run> root <sig> [slice [m:l]] tick <t> phase at|pre boundary decision|mem|x|cdc|module stop <identifier> [collapsed <n>] [budget <n>] [status ...] [reason ...] [truncated ...]
  candidate <sig> [slice [m:l]] tick <t> phase at|pre
```

| Field | Meaning |
|---|---|
| `root`, `tick`, `phase` | The sample the trace started from |
| `boundary` | Where the trace was asked to stop: a decision point, a memory, an X source, a clock-domain crossing, a module port |
| `stop` | Why it stopped (an identifier such as `boundary`, `budget`, `primary_input`) |
| `collapsed`, `budget` | Hops merged away, and the hop budget it ran under |
| `candidate` rows | Signals reached but not expanded |

The hops are `driver` rows: the first hop's `parent` is the trace (or a `diverge` row), each later hop's
`parent` is the hop before it, using the same `parent` mechanism as `evidence`. Rules: `stop` is an identifier;
candidates are not sampled later than the root; a driver whose parent is a trace or driver shares its run and is
not sampled later than its parent; a driver parent chain never loops.

```
trace t1 run ra root tb.q slice [7:0] tick 100 phase at boundary mem stop budget collapsed 2 budget 8 status partial reason hop_budget truncated 3
  candidate tb.a tick 90 phase at
```

#### driver

```
driver <id> run <run> signal <sig> [slice [m:l]] tick <t> phase at|pre kind <kind> value <v> check ok|mismatch|unchecked [computed <v>] [clock <sig>] [edge posedge|negedge] [branch "<text>"] [dropped <n>] [cell <inst>] [celltype <atom>] [function "<expr>"] [parent <id>] [status ...] [reason ...] [truncated ...] [end_line <n>] [@ path:line]
  input <sig> [slice [m:l]] role data|select|clock|reset|enable|set|scan value <v> tick <t> phase at|pre [@ path:line]
  guard <index> text "<condition>" truth true|false|unknown [@ path:line]
```

| Field | Meaning |
|---|---|
| `kind` | `assign`, `always_ff`, `always_comb`, `always_latch`, `initial`, `port`, `cell` (gate level), `const`, `primary_input`, `undriven`, `unresolved` |
| `value` | The value recorded in the capture |
| `check` | Whether the assignment, evaluated on its inputs, reproduces `value` |
| `computed` | The evaluated value, present exactly when `check mismatch` |
| `clock`, `edge` | The clocking edge, for sequential drivers |
| `branch` | The taken branch, as source text |
| `dropped` | Inactive drivers of the same signal left out of the row |
| `cell`, `celltype`, `function` | Gate-level instance, library cell, and its logic function |
| `end_line` | Last line of a multi-line assignment; the cite gives the first |
| `input` rows | Each input with its role and the sample (tick, phase) the assignment read |
| `guard` rows | Conditions on the path to the assignment, in source order |

Rules: `computed` is required for `check mismatch` and forbidden otherwise, and must differ from `value` with the
same width; `value missing` requires `check unchecked`. Values and inputs match their slice width. Source kinds
(`assign`, `always_*`, `initial`) require an `@ path:line` cite; `kind cell` requires `cell`, every other kind
forbids `cell`/`celltype`/`function`; leaf kinds (`const`, `primary_input`, `undriven`, `unresolved`) forbid inputs
and guards. `clock` and `edge` go together. No input is sampled later than the driven value. `end_line` needs the
cite and is `>=` its line. Guard indices strictly increase. A driver cannot be its own parent.

```
driver drv-529 run r-broken signal tb.dut.pause.pause_reg tick 65000 phase at kind always_ff value 1 check ok clock tb.dut.clk edge posedge dropped 3 parent drv-507 @ rtl/axis_fifo.v:529
  input tb.dut.pause_req role data value 1 tick 65000 phase pre
  guard 0 text "FRAME_PAUSE && !(m_axis_tvalid && m_axis_tready) && !pause_frame_reg" truth true
```

#### noload

Negative causality: why a register did not load at an edge where it could have.

```
noload <id> run <run> signal <sig> [slice [m:l]] site <id> edge_tick <t> [clock <sig>] [edge posedge|negedge] failed <n> passed <n> unknown <n> total <n> [distance <n>] [blocking <index>] [status ...] [reason ...] [truncated ...]
  guard <index> text "<condition>" truth true|false|unknown [@ path:line]
```

| Field | Meaning |
|---|---|
| `site` | The candidate assignment: a `driver` or `evidence` id |
| `edge_tick` | The opportunity edge |
| `failed`, `passed`, `unknown`, `total` | Guard tally on the path to the site |
| `distance` | How many guards would have to flip for the load to happen |
| `blocking` | Index of the first guard (in source order) that failed |

Rules: `failed + passed + unknown == total`; `failed + unknown >= 1` (all guards passing does not explain a missing
load); `distance == failed` when `unknown == 0`, and `distance` is absent when `unknown > 0`; `blocking` requires
`failed >= 1`, must name a listed `false` guard, and no lower-indexed listed guard may be `false`. Untruncated guard
rows must match the declared counts exactly; truncated rows may not exceed them. `site` and the row share a run
when the site is a driver.

```
noload n1 run ra signal tb.q site e-site edge_tick 500 clock tb.clk edge posedge failed 1 passed 1 unknown 0 total 2 distance 1 blocking 1
  guard 0 text "FRAME_PAUSE" truth true @ fifo.v:519
  guard 1 text "!pause_frame_reg" truth false @ fifo.v:528
```

#### xclass

```
xclass <id> run <run> signal <sig> [slice [m:l]] bit <n> tick <t> phase at|pre class real_x|false_x_pessimism|unknown [proven 0|1] [cuts <n>] [nodes <n>] [vars <n>] [seed <atom>] [limits <k=v,...>] [status ...] [reason ...] [truncated ...]
  witness 1|2 yields 0|1 assign <cut=bits,...>
```

| Field | Meaning |
|---|---|
| `class` | `real_x` (the bit depends on X sources), `false_x_pessimism` (simulation shows X but the bit is constant), `unknown` |
| `proven` | The constant value of a pessimistic X |
| `witness` rows | Two assignments to the X cut points that yield different bit values |
| `cuts`, `nodes`, `vars`, `seed`, `limits` | Size of the cut and of the problem, and the solver limits it ran under |

Rules: `bit` lies inside the slice; `proven` is required for `false_x_pessimism` and forbidden otherwise; `real_x`
requires exactly two witnesses (ordinals 1 and 2) yielding different values, and other classes forbid witnesses;
`unknown` requires `reason`; witness assignments are binary.

```
xclass xc-bit3 run r-x signal tb.u_fifo.gen_normal_fifo.rdata_int slice [15:0] bit 3 tick 40000 phase at class false_x_pessimism proven 1 cuts 1 nodes 3 vars 1
```

#### memread / memwrite

```
memread <id> run <run> signal <sig> tick <t> phase at|pre accept <t> address <hex> latency <n> [rdw old|new|nochange|undefined] recorded <v> [rebuilt <v>] check ok|mismatch|unchecked [status ...] [reason ...] [truncated ...] [@ path:line]
memwrite <id> read <memread> run <run> lane <n> state written|unwritten|ambiguous [port <atom>] [edge_tick <t>] [address <hex>] [data <v>] [alias yes|no] [status ...] [reason ...] [truncated ...] [@ path:line]
```

| Field | Meaning |
|---|---|
| `accept`, `tick`, `latency` | When the read was accepted, when its data was sampled, and the latency in cycles |
| `rdw` | Read-during-write behaviour of the memory |
| `recorded`, `rebuilt` | The data in the capture, and the data rebuilt from the lane writers |
| `lane`, `state` | One writer row per lane; `unwritten` and `ambiguous` lanes are explicit rows |
| `alias` | Whether the write address may alias the read address through truncated or wrapped decoding |

Rules: `accept <= tick`; `check ok` requires `rebuilt == recorded`, `mismatch` requires them to differ, and both
require `rebuilt`; `recorded missing` requires `check unchecked`; `rebuilt` is never `missing`. `written` requires
`port`, `edge_tick`, `address`, `data`; `unwritten` forbids them and `alias`. A writer shares its read's run and
its `edge_tick` is not after the read's `accept`; one lane may list several writers only if all are `ambiguous`.

```
memwrite mw-l2 read mr-1 run r-mem lane 2 state unwritten
```

#### sdfcheck / sdfarc

Check names follow the SDF timing-check keywords (IEEE 1497 SDF; no URL verified for this document).

```
sdfcheck <id> run <run> check setup|hold|recovery|removal|width instance <inst> pin <pin> [ref_pin <pin>] ref_tick <t> data_tick <t> [separation <dec>] limit <dec> [slack <dec>] unit fs|ps|ns|us|ms|s corner min|typ|max sdf <path> sha256 <hex> result pass|violation|unchecked [status ...] [reason ...] [truncated ...]
sdfarc <id> run <run> instance <inst> from <pin> to <pin> [edge posedge|negedge] in_tick <t> [out_tick <t>] delay <dec> [observed <dec>] unit ... corner ... sdf <path> sha256 <hex> result ok|mismatch|unchecked [status ...] [reason ...] [truncated ...]
```

| Field | Meaning |
|---|---|
| `ref_tick`, `data_tick` | Reference (clock) event and data event, in run ticks |
| `separation`, `limit`, `slack` | Observed separation, the SDF limit, and `separation - limit`, all in `unit` |
| `corner` | Which value of the SDF `(min:typ:max)` triple applied |
| `delay`, `observed` | Annotated and observed arc delay |

Rules: `slack == separation - limit` exactly (decimal arithmetic, so `0.3 - 0.1 == 0.2`); `pass` iff `slack >= 0`.
`unchecked` is a first-class result: it requires `reason` and forbids `separation` and `slack` (or `out_tick` and
`observed`), so it can never be read as a pass. `width` forbids `ref_pin`; the other checks require it. For arcs,
`out_tick >= in_tick`, and `ok` iff `observed == delay`.

```
sdfcheck sc-hold run r-gls check hold instance tb.dut._1234_ pin D ref_pin CLK ref_tick 200000 data_tick 200010 separation 0.01 limit 0.05 slack -0.04 unit ns corner typ sdf core.sdf sha256 <64 hex> result violation
```

#### query

```
query <id> run <run> expr "<expression>" window <lo>-<hi> [clock <sig>] [edge posedge|negedge] [count <n>] [uncertain yes|no] [status ...] [reason ...] [truncated ...]
  match <tick> value <v>
  transition <from> <to> first <tick> count <n>
  violation start <tick> deadline <tick>
  pending start <tick> deadline <tick>
```

| Field | Meaning |
|---|---|
| `expr` | The query, quoted; TOF does not parse its language |
| `match` rows | Listed results, or |
| `count` / `transition` rows | an aggregate: a match count, or FSM transitions with first tick and occurrence count |
| `violation` rows | Obligations that started and missed their deadline inside the window |
| `pending` rows | Obligations still open when the window ended |
| `uncertain` | Whether X or missing samples made the result uncertain |

Rules: `match` rows exclude `count` and `transition` rows; match ticks strictly increase inside `window`;
transitions start inside `window` with `count >= 1`; a violation satisfies `lo <= start <= deadline <= hi`; a
pending obligation starts inside `window` and its deadline is after `hi`. `clock` and `edge` go together.

```
query q1 run ra expr "req |-> ##[1:3] ack" window 0-100 clock tb.clk edge posedge uncertain no
  violation start 50 deadline 80
```

#### measure

```
measure <id> kind <namespace.kind> subject <atom> [run <id>] [corner <atom>] [<key> <value>]... [artifact <path> sha256 <hex>]... [status ...] [reason ...] [truncated ...] [@ path:line]
```

Analog and physical observations share one row. The alternative, one statement per measurement type, would grow
the core grammar every time a new tool view needs a row and would duplicate the same id, subject, corner, artifact,
and completeness fields seven times. A namespaced `kind` that selects a key schema keeps the core small while still
validating each kind strictly, the same small-core-plus-facets pattern as OpenLineage custom facets
(https://openlineage.io/docs/spec/facets/custom-facets). A key whose unit is fixed carries it as a suffix
(`_s` seconds, `_v`, `_a`, `_um`, `_f`, `_ohm`, `_siemens`), so a number can never lose its unit; a key whose unit
varies is paired with an explicit `unit` key. Values keep the bytes they were written with.

| Kind | Keys (required in bold) | Row rules |
|---|---|---|
| `analog.op` | **`region`** (`cutoff`, `subthreshold`, `triode`, `saturation`, `breakdown`), `id_a`, `vgs_v`, `vds_v`, `vth_v`, `vdsat_v`, `gm_siemens`, `headroom` (`ok`, `low`) | `corner` required |
| `analog.shift` | **`param`**, **`from`**, **`to`**, **`delta`** (signed), **`unit`** (`s V A um F ohm Hz W siemens`) | `corner` forbidden; `from != to` |
| `ms.edge` | **`event`**, **`t_s`**, `diff_v`, `kickback_v`, `settling_error_v`, `meta_lo_s`, `meta_hi_s`, `censored` (comma list of keys), `codes` (`name=bits,...`) | meta bounds together, `lo <= hi`; censored keys present in the row |
| `layout.drc_cluster` | **`rules`** (comma list), **`bbox_um`** (`x0,y0,x1,y1`), **`markers`** | `artifact` required; `x0 <= x1`, `y0 <= y1`; `markers >= 1` |
| `sta.path` | **`endpoint`**, `startpoint`, **`slack_s`** (signed), `cell_delay_s`, `net_delay_s` | delays `>= 0`; the `@` cite may point at the RTL |
| `lvs.mismatch` | **`type`** (`net`, `device`, `port`, `property`), `layout`, `schematic` | `artifact` required; `layout` or `schematic` |
| `pex.attribution` | `cap_f`, `res_ohm`, `share`, `layer`, `coupled_to` | `artifact` required; `cap_f` or `res_ohm`; `share` in [0,1] |
| `x.<vendor>.<name>` | any identifier keys | carried unchecked, like an `ext` facet |

Rules: an unregistered kind that is not `x.<vendor>.<name>` fails; a key may appear once, must be an identifier,
and may not be one of this statement's keywords; numeric values are signed decimals.

```
measure drc-1 kind layout.drc_cluster subject sar_adc_dac rules m1.1,m1.2 bbox_um 12.4,3.1,15.9,4.8 markers 7 artifact sar_adc.drc.rpt sha256 <64 hex>
```

#### Validating documents built in code

Models check their own row-local rules when constructed. Rules that span rows (id resolution, hop run and tick
order, memory writers) need the whole document: `tof.validate_document(doc)` emits the canonical text, parses it
back, and raises `TofParseError` naming the line of the canonical form that broke a rule.

## Extension

New statement types can be added by:
1. Defining a new keyword (not conflicting with existing ones)
2. Adding the production rule to the EBNF grammar
3. Implementing the parser handler

Existing parsers must reject unknown keywords with a clear error (not silently skip).
This ensures forward-incompatible changes are caught immediately.

Format version remains `tapeout 1`. New statements are additive and optional. Files that
omit them still parse.

## Canonical Form

The emitter produces a canonical form that is a fixed point:
`emit(parse(emit(x))) == emit(parse(emit(parse(emit(x)))))`.

Registers are sorted by (offset, name). Fields are sorted by lsb. `ext` rows are sorted by
(vendor, key). Claims, evidence, coverage, regview, binds, and omitted rows keep document
order. After the subject body the sections are `design`, `run`, `bind`, `claim`, `evidence`,
`coverage`, `regview`, `diverge`, `trace`, `driver`, `noload`, `xclass`, `memread`, `memwrite`,
`sdfcheck`, `sdfarc`, `query`, `measure`, `omitted`, `finding`, each preceded by one blank line
(the first section after a non-empty body follows it directly, as before). Child rows follow
their parent, grouped by child keyword in the order the grammar lists them; simulation-debug
rows emit their optional fields in grammar order. Ids are emitted bare;
other atoms are quoted when they hold whitespace, `"`, `@`, or `-` (so `AXI4-Lite` and
`"ot-hops"` are quoted, `e-wave` is not).
This ensures two runs on the same design produce identical output.
