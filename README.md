# TOF — Tapeout Object Format

[![CI](https://github.com/Tapeout-Labs/tof/actions/workflows/ci.yml/badge.svg)](https://github.com/Tapeout-Labs/tof/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A flat-text format for hardware integration contracts. One fact per line.
Permitted nesting is `field` under `register` (two spaces) and `enum` under `field`
(four spaces). Deterministic grammar. Designed to be readable in a git diff,
parseable by an LLM, and consumed by machines without an XML/JSON library.

```
tapeout 1
ip dma_engine revision v2.0 top dma_top

register CONTROL offset 0x00000000 reset 0x00000000 block dma_regs @ dma.rdl:15
  field EN [0:0] reset 0x0 sw rw @ dma.rdl:16
  field START [1:1] reset 0x0 sw rw @ dma.rdl:17

port clk_i input @ rtl/dma_top.sv:3
port data_o output [63:0] @ rtl/dma_top.sv:9
port awvalid_i input bus axi_s role AWVALID

protocol axi4_lite
signal AWVALID protocol axi4_lite on master output on slave input required

interrupt completion_irq_o dest plic irq 7 @ rtl/dma_top.sv:12
reset rst_ni polarity active_low @ rtl/dma_top.sv:4

bind field:dma_regs.CONTROL.EN -> define:DMA_CONTROL_EN_MASK value 0x00000001 confirmed
bind bus:axi_s -> bus:noc_m0 confirmed

finding REG-001 blocking "CONTROL.MODE reset changed" before 0x0 after 0x2 register dma_regs.CONTROL field MODE @ dma.rdl:18
```

A fail ticket:

```
tapeout 1
fail alu_pipe.directed seed 1 stage sim tool verilator

event error time 75000 component tb.scoreboard tag MISCMP expected 0x0100 actual 0x00ff @ tb/alu_pipe_tb.sv:88
wave dut.result_o time 75000 value 0x00ff
wave dut.opcode time 75000 value 0x0
file sim.log fileset fail
file wave.fst fileset fail

ticket blame tb confidence 0.82 owner dv cluster 7f3a
finding TKT-001 blocking "scoreboard expected add, DUT subtracted" @ rtl/alu_pipe.sv:42
```

Engineering state on a fail: hops as evidence with a parent, a wave window cite, typed
edges with producer and revision validity, and claims scoped to a revision. This block is a
syntax sampler that parses; the per-design examples are `examples/stall_fail.tapeout`,
`examples/picorv32_coverage.tapeout`, and `examples/sha256_regview.tapeout`:

```
tapeout 1
fail stall_tb.dut_bug revision b16f2be75d2f stage sim tool verilator

evidence e-div provenance deterministic_observation cite wave stall_tb.u_dut.rdata_o time 25-35 note "rdata_o 0xa5 -> 0x5a while rvalid && !rready"
evidence e-wave provenance deterministic_observation cite stall_inject.sv:40 parent e-div
evidence e-det provenance deterministic_observation cite tb.sv:31 parent e-wave note "detection site, not owner"
claim ot-hops-claim subject failure predicate ownership value rtl_dut validity supported ownership rtl_dut revision b16f2be75d2f producer investigate evidence e-wave
bind evidence:e-wave -> evidence:e-div relation derived_from exact producer investigate valid_from b16f2be75d2f evidence e-wave
coverage cov-up tool verilator version 5.050 testbench testbench.v revision 0836050971b3 file picorv32.v line 167/180 toggle 6933/8630 @ coverage.dat:1
regview e-rdl-ctrl view rdl golden register SHA256_CTRL field INIT offset 0x00000010 bit 0 @ sha256_reg.rdl:95
omitted evidence:e-log reason policy classification restricted
```

## Install

```
pip install tapeout-tof
```

(PyPI package name is `tapeout-tof`; the import is still `tof`.)

## Usage

```python
from tof import parse_tapeout, emit_ip, IpSnapshot

# parse a .tapeout file
doc = parse_tapeout(open("review.tapeout").read())
print(doc.ip.registers[0].qualified_name)  # "dma_regs.CONTROL"

# emit from a snapshot
text = emit_ip(snapshot, top="dma_top")
```

## Develop

```
pip install -e ".[dev]"
ruff check tof/ tests/
pytest -q
```

## Grammar

The formal grammar is at [`tof/grammar.ebnf`](tof/grammar.ebnf). Full keywords, one fact
per line. Unknown keywords fail the parse. Format version is `tapeout 1`; new statements
are additive and optional so existing files still parse.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

## Docs

Full format specification: [docs.tapeoutlabs.com](https://docs.tapeoutlabs.com)

## Links

- [tapeoutlabs.com](https://tapeoutlabs.com)
- [HuggingFace](https://huggingface.co/tapeout-labs)

## Authors

- [Justin](https://github.com/Justin-Meme-Sometimes)
- [Ayo](https://github.com/elcruzo)
- [Darin](https://github.com/StandardPropaganda)
