# Tapeout Object Format Specification

Version: 1

## Overview

A `.tapeout` file is a line-oriented, plain-text representation of hardware integration
data. It normalizes registers, ports, interrupts, firmware defines, and review findings
into a single flat format suitable for version control, LLM consumption, and machine parsing.

The format is defined by the EBNF grammar at `tof/grammar.ebnf`. This document provides
a human-readable specification of the same rules.

## Document Structure

Every `.tapeout` file begins with a header:

```
tapeout <version>
<subject>
```

Where `<version>` is currently `1` and `<subject>` is either:
- `ip <name> [revision <rev>] [top <module>]`
- `soc [<name>]`

After the header, the body contains any number of statements, blank lines, or comments.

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
| Identifier | Bareword (no whitespace, no `"`) | `clk_i`, `dma_regs.CONTROL` |
| Bitrange | `[msb:lsb]` | `[31:0]`, `[7:4]` |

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
Multiple `@` annotations may trail a finding statement.

## Statement Types

### IP Interface Facts

#### port

```
port <name> <direction> [<bitrange>] [unresolved] [@ source]
```

Direction is one of: `input`, `output`, `inout`.
Bitrange gives the vector width (omitted for single-bit ports).
`unresolved` marks ports whose width could not be statically evaluated.

#### register

```
register <name> offset <hex> [width <int>] [reset <hex>] [block <name>] [owner <name>] [@ source]
```

Width defaults to 32. The reset value is the composed word (recomputed from fields).
Block gives the address-block path for qualified naming.

#### field

```
  field <name> <bitrange> [reset <hex>] [sw <access>] [hw <access>] [@ source]
```

Must be indented exactly two spaces and must follow a `register` statement.
Access is one of: `rw`, `r`, `w`, `rw1c`, `rw1s`, `rw0c`, `na`.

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

### Cross-Artifact Relationships

#### bind

```
bind <node_ref> -> <node_ref> [value <hex>] [confidence <float>] [confirmed|proposed] [@ source]
```

A `node_ref` has the form `<kind>:<dotted.name>` where kind is one of:
`register`, `field`, `port`, `interrupt`, `reset`, `clock`, `param`, `define`,
`assertion`, `region`, `wrapper`, `vplan`, `signal`.

Trust tiers:
- `confirmed` — deterministic structural evidence (default)
- `proposed` — AI output, requires human review

### Review Results

#### finding

```
finding <rule_id> <status> <severity> <"title"> [before <v>] [after <v>] [register <name>] [field <name>] [port <name>] [reset_sig <name>] [candidate_reset_sig <name>] [offset <hex>] [offset_after <hex>] [confidence <float>] [reasons <comma-list>] [desc <"text">] [@ source]...
```

Status: `confirmed`, `proposed`, `unknown`.
Severity: `blocking`, `warning`, `info`.
Title must be a quoted string.
Multiple source annotations are permitted.

## Extension

New statement types can be added by:
1. Defining a new keyword (not conflicting with existing ones)
2. Adding the production rule to the EBNF grammar
3. Implementing the parser handler

Existing parsers must reject unknown keywords with a clear error (not silently skip).
This ensures forward-incompatible changes are caught immediately.

## Canonical Form

The emitter produces a canonical form that is a fixed point:
`emit(parse(emit(x))) == emit(parse(emit(parse(emit(x)))))`.

Registers are sorted by (offset, name). Fields are sorted by lsb.
This ensures two runs on the same design produce identical output.
