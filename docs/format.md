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

- One fact per line. The only nesting is `field` under `register` (two-space indent) and
  `enum` under `field` (four-space indent).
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

After the header, an `ip` or `soc` body is any number of statements, blank lines, or comments. A `fail` body is only `event`, `wave`, `ticket`, `cluster`, `file`, `fileset`, `ext`, `finding`, `bind`, `claim`, `evidence`, `coverage`, `regview`, `omitted`, comments, or blanks — not `register` or other IP/SoC facts.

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
wave <dotted.signal> time <int> value <atom> [@ source]
```

`value` is hex for hardware (`0x00ff`). Signal is the hierarchical name as the waveform names it (`dut.result_o`); quote it only when it holds whitespace or `"`.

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
bind <node_ref> -> <node_ref> [relation <relation>] [value <hex>] [confidence <float>] [exact|confirmed|proposed] [producer <atom>] [valid_from <atom>] [valid_until <atom>] [evidence <id>]... [@ source]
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
evidence <id> provenance <token> cite <path:line | wave <signal> time <t> | wave <signal> time <lo>-<hi>> [parent <id>] [note <"text">]
```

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
`evidence ... parent <id>` — must land on an `evidence`, `coverage`, or `regview` id declared
in the same document, or on an `omitted evidence:<id>` row. Otherwise the parse fails naming
the referrer and the id. Declaration order does not matter. Ids are unique across `evidence`,
`coverage`, and `regview`; claim ids are unique among claims. A duplicate fails the parse.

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
order. After the subject body the sections are `bind`, `claim`, `evidence`, `coverage`,
`regview`, `omitted`, `finding`, each preceded by one blank line. Ids are emitted bare;
other atoms are quoted when they hold whitespace, `"`, `@`, or `-` (so `AXI4-Lite` and
`"ot-hops"` are quoted, `e-wave` is not).
This ensures two runs on the same design produce identical output.
