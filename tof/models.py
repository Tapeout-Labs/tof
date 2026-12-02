import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from itertools import pairwise
from typing import Literal, get_args

from pydantic import BaseModel, field_validator, model_validator

# Object ids are barewords: any run without whitespace or '"'. They are never quoted on emit.
_REF_ID_RE = re.compile(r'^[^\s"]+$')
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Typed relation vocabulary for `bind ... relation`. See rules 069/089 (identity and cross-domain mapping).
# `member_of` is containment read from a netlist/hierarchy artifact, not a cross-view lowering.
MAPPING_RELATIONS = frozenset(
    {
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
)


def require_ref_id(value: str) -> str:
    if not _REF_ID_RE.match(value) or value == "@":
        raise ValueError(f"id must be a bareword without whitespace or '\"', got {value!r}")
    return value


def require_identifier(value: str) -> str:
    if not _IDENTIFIER_RE.match(value):
        raise ValueError(f"expected identifier (letter or _, then letters/digits/_/$), got {value!r}")
    return value


def require_relation(value: str) -> str:
    if value not in MAPPING_RELATIONS:
        raise ValueError(f"unknown relation {value!r}; expected one of {', '.join(sorted(MAPPING_RELATIONS))}")
    return value


# Sampled values are four-state, MSB first, one character per bit. `missing` (no sample in the capture) is a
# distinct literal and is never written as `x`.
MISSING = "missing"
_FOUR_STATE_RE = re.compile(r"^[01xz]+$")
_BITS_RE = re.compile(r"^[01]+$")
# Signed decimal with optional fraction and exponent: `12`, `-0.25`, `1.5e-9`. No leading zeros, no `+`.
_DECIMAL_RE = re.compile(r"^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$")
# IEEE 1364 $timescale magnitudes and units, written without a space: `1ps`, `10ns`, `100us`.
_TIMESCALE_RE = re.compile(r"^(1|10|100)(s|ms|us|ns|ps|fs)$")
_DEFINE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(=[^\s\",]*)?$")


def require_probability(value: float) -> float:
    if not 0.0 <= value <= 1.0:
        raise ValueError(f"confidence must be in [0,1], got {value:g}")
    return value


def require_span(value: tuple[int, int], label: str) -> tuple[int, int]:
    lo, hi = value
    if lo < 0 or hi < lo:
        raise ValueError(f"{label} must satisfy 0 <= lo <= hi, got {lo}-{hi}")
    return value


def require_four_state(value: str, label: str = "value") -> str:
    if value != MISSING and not _FOUR_STATE_RE.match(value):
        raise ValueError(f"{label} must be four-state 0/1/x/z MSB-first or 'missing', got {value!r}")
    return value


def require_bits(value: str, label: str) -> str:
    if not _BITS_RE.match(value):
        raise ValueError(f"{label} must be binary 0/1 MSB-first, got {value!r}")
    return value


def require_decimal(value: str, label: str) -> str:
    if not _DECIMAL_RE.match(value):
        raise ValueError(f"{label} must be a signed decimal such as 12, -0.25 or 1.5e-9, got {value!r}")
    return value


def require_timescale(value: str) -> str:
    if not _TIMESCALE_RE.match(value):
        raise ValueError(f"timescale must be 1|10|100 followed by s|ms|us|ns|ps|fs, got {value!r}")
    return value


def require_define(value: str) -> str:
    if not _DEFINE_RE.match(value):
        raise ValueError(f"define must be NAME or NAME=VALUE, got {value!r}")
    return value


def slice_width(bit_slice: tuple[int, int] | None) -> int | None:
    return None if bit_slice is None else bit_slice[0] - bit_slice[1] + 1


def require_slice(value: tuple[int, int] | None) -> tuple[int, int] | None:
    if value is not None and not value[0] >= value[1] >= 0:
        raise ValueError(f"slice must be [msb:lsb] with msb >= lsb >= 0, got [{value[0]}:{value[1]}]")
    return value


def check_width(value: str | None, bit_slice: tuple[int, int] | None, label: str) -> None:
    """A sampled value's width must equal the declared slice width when both are present."""
    width = slice_width(bit_slice)
    if value is None or value == MISSING or width is None:
        return
    if len(value) != width:
        raise ValueError(f"{label} {value!r} is {len(value)} bits but slice [{bit_slice[0]}:{bit_slice[1]}] is {width}")


def phase_key(tick: int, phase: str) -> tuple[int, int]:
    """Total order on sample points: `pre` T (strictly before the edge at T) precedes `at` T."""
    return tick, 0 if phase == "pre" else 1


class Provenance(BaseModel):
    artifact: str
    line: int | None = None
    extractor: str

    @field_validator("line")
    @classmethod
    def line_nonzero(cls, value: int | None) -> int | None:
        if value is not None and value < 1:
            raise ValueError("provenance line must be >= 1 when present")
        return value

    def __str__(self) -> str:
        if self.line is not None:
            return f"{self.artifact}:{self.line}"
        return self.artifact


class PortDirection(str, Enum):
    INPUT = "input"
    OUTPUT = "output"
    INOUT = "inout"


class ResetPolarity(str, Enum):
    ACTIVE_LOW = "active_low"
    ACTIVE_HIGH = "active_high"


class AccessType(str, Enum):
    RW = "rw"
    RO = "r"
    WO = "w"
    RW1C = "rw1c"
    RW1S = "rw1s"
    RW0C = "rw0c"
    NA = "na"


class ConnectionStyle(str, Enum):
    NAMED = "named"
    POSITIONAL = "positional"
    WILDCARD = "wildcard"
    EMPTY = "empty"


class FindingSeverity(str, Enum):
    BLOCKING = "blocking"
    WARNING = "warning"
    INFO = "info"


class BindTrust(str, Enum):
    EXACT = "exact"
    CONFIRMED = "confirmed"
    PROPOSED = "proposed"


class NodeKind(str, Enum):
    """Well-known node kinds. The grammar accepts any identifier as a kind; these are the documented ones."""

    REGISTER = "register"
    FIELD = "field"
    PORT = "port"
    INTERRUPT = "interrupt"
    RESET = "reset"
    CLOCK = "clock"
    PARAM = "param"
    DEFINE = "define"
    ASSERTION = "assertion"
    REGION = "region"
    WRAPPER = "wrapper"
    VPLAN = "vplan"
    SIGNAL = "signal"
    BUS = "bus"
    PROTOCOL = "protocol"
    MODE = "mode"
    FILESET = "fileset"
    BLOCK = "block"
    FILE = "file"
    CLAIM = "claim"
    EVIDENCE = "evidence"
    ATTEMPT = "attempt"
    EVENT = "event"
    WAVE = "wave"
    TICKET = "ticket"
    CLUSTER = "cluster"
    FOCUS = "focus"
    OBJECT = "object"
    RTL = "rtl"
    SOURCE = "source"
    SYNTH = "synth"
    STA = "sta"
    OPENDB = "opendb"
    RDL = "rdl"
    HEADER = "header"
    IPXACT = "ipxact"
    FIRMWARE = "firmware"
    COVERAGE = "coverage"
    REGVIEW = "regview"
    LOG = "log"
    REPORT = "report"
    TESTBENCH = "testbench"


class EnumUsage(str, Enum):
    READ = "read"
    WRITE = "write"
    READ_WRITE = "read_write"


class SignalPresence(str, Enum):
    REQUIRED = "required"
    OPTIONAL = "optional"


class TimingEdge(str, Enum):
    RISE = "rise"
    FALL = "fall"


class TimingKind(str, Enum):
    MIN = "min"
    MAX = "max"


class Port(BaseModel):
    name: str
    direction: PortDirection
    width: int = 1
    width_unresolved: bool = False
    interface_type: str | None = None
    modport: str | None = None
    bus: str | None = None
    role: str | None = None
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Port):
            return False
        return self.name == other.name


class Enumeration(BaseModel):
    name: str
    value: int
    description: str | None = None
    usage: EnumUsage | None = None
    source: Provenance | None = None


class Field(BaseModel):
    name: str
    lsb: int
    width: int
    sw_access: AccessType = AccessType.RW
    hw_access: AccessType = AccessType.NA
    reset: int | None = None
    enumerations: list[Enumeration] = []
    alias_of: str | None = None
    broadcast_to: str | None = None
    source: Provenance

    @property
    def msb(self) -> int:
        return self.lsb + self.width - 1


class Register(BaseModel):
    name: str
    offset: int
    width: int = 32
    fields: list[Field] = []
    count: int | None = None
    stride: int | None = None
    owner: str | None = None
    block_path: str | None = None
    source: Provenance

    @property
    def qualified_name(self) -> str:
        if self.block_path:
            return f"{self.block_path}.{self.name}"
        return self.name

    def get_field(self, name: str) -> Field | None:
        for f in self.fields:
            if f.name == name:
                return f
        return None

    @property
    def reset_word(self) -> int:
        word = 0
        for f in self.fields:
            if f.reset is not None:
                word |= (f.reset & ((1 << f.width) - 1)) << f.lsb
        return word


class Clock(BaseModel):
    name: str
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)


class Reset(BaseModel):
    name: str
    polarity: ResetPolarity
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Reset):
            return False
        return self.name == other.name


class Interrupt(BaseModel):
    name: str
    width: int = 1
    destination: str | None = None
    cpu_irq: int | None = None
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Interrupt):
            return False
        return self.name == other.name


class Parameter(BaseModel):
    name: str
    value: str | int | float | None = None
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Parameter):
            return False
        return self.name == other.name


class PortConnection(BaseModel):
    port_name: str | None = None
    net_expr: str | None = None


class ModuleInstantiation(BaseModel):
    module_name: str
    instance_name: str
    connections: list[PortConnection] = []
    connection_style: ConnectionStyle = ConnectionStyle.NAMED
    source: Provenance


class IpInstance(BaseModel):
    module_name: str
    instance_name: str
    parameter_overrides: dict[str, str] = {}
    source: Provenance


class AddressRegion(BaseModel):
    name: str
    base: int
    size: int
    owner: str | None = None
    source: Provenance

    @property
    def end(self) -> int:
        return self.base + self.size


class BusDirection(str, Enum):
    SLAVE = "slave"
    MASTER = "master"
    SYSTEM = "system"


class BusInterface(BaseModel):
    name: str
    protocol: str
    direction: BusDirection
    base: int | None = None
    size: int | None = None
    source: Provenance


class Protocol(BaseModel):
    name: str
    source: Provenance


class ProtocolSignalOn(BaseModel):
    bus_direction: BusDirection
    direction: PortDirection


class ProtocolSignal(BaseModel):
    name: str
    protocol: str
    on: list[ProtocolSignalOn] = []
    width: int | None = None
    presence: SignalPresence | None = None
    source: Provenance


class RegisterBlock(BaseModel):
    name: str
    base: int | None = None
    size: int | None = None
    width: int | None = None
    region: str | None = None
    source: Provenance


class FileSet(BaseModel):
    name: str
    view: str | None = None
    language: str | None = None
    source: Provenance


class FileRef(BaseModel):
    path: str
    fileset: str
    source: Provenance


class ClockDomain(BaseModel):
    name: str
    signals: list[str]
    module: str | None = None
    source: Provenance


class PortTiming(BaseModel):
    port: str
    clock: str
    delay: int
    edge: TimingEdge | None = None
    kind: TimingKind | None = None
    source: Provenance

    @field_validator("delay")
    @classmethod
    def delay_is_percent_of_cycle(cls, value: int) -> int:
        if not 0 <= value <= 100:
            raise ValueError("timing delay must be 0-100 percent of clock cycle")
        return value


class Mode(BaseModel):
    name: str
    when_field: str | None = None
    when_value: int | None = None
    source: Provenance


class FieldAccess(BaseModel):
    field: str
    sw: AccessType
    mode: str | None = None
    source: Provenance


class TypedExtension(BaseModel):
    vendor: str
    key: str
    value: str | int | float
    source: Provenance


class FirmwareDefine(BaseModel):
    name: str
    value: int | str
    source: Provenance


class AssertionRef(BaseModel):
    name: str
    referenced_signals: list[str] = []
    expected_values: dict[str, int | str] = {}
    source: Provenance


class InterruptMapping(BaseModel):
    signal: str
    cpu_irq: int
    source: Provenance


class VerificationPlanItem(BaseModel):
    item_id: str
    description: str
    referenced_signals: list[str] = []
    referenced_registers: list[str] = []
    source: Provenance


class IpSnapshot(BaseModel):
    name: str
    version: str | None = None
    ports: list[Port] = []
    registers: list[Register] = []
    interrupts: list[Interrupt] = []
    clocks: list[Clock] = []
    resets: list[Reset] = []
    parameters: list[Parameter] = []
    instances: list[IpInstance] = []
    bus_interfaces: list[BusInterface] = []
    protocols: list[Protocol] = []
    protocol_signals: list[ProtocolSignal] = []
    blocks: list[RegisterBlock] = []
    filesets: list[FileSet] = []
    files: list[FileRef] = []
    clock_domains: list[ClockDomain] = []
    timings: list[PortTiming] = []
    modes: list[Mode] = []
    field_accesses: list[FieldAccess] = []
    extensions: list[TypedExtension] = []

    def get_register(self, name: str) -> Register | None:
        for r in self.registers:
            if r.name == name:
                return r
        return None

    def get_port(self, name: str) -> Port | None:
        for p in self.ports:
            if p.name == name:
                return p
        return None


class SocSnapshot(BaseModel):
    wrapper_ports: list[Port] = []
    wrapper_resets: list[Reset] = []
    instantiations: list[ModuleInstantiation] = []
    interrupt_map: list[InterruptMapping] = []
    firmware_defines: list[FirmwareDefine] = []
    assertions: list[AssertionRef] = []
    verification_plan_items: list[VerificationPlanItem] = []
    address_regions: list[AddressRegion] = []
    registers: list[Register] = []
    protocols: list[Protocol] = []
    protocol_signals: list[ProtocolSignal] = []
    blocks: list[RegisterBlock] = []
    filesets: list[FileSet] = []
    files: list[FileRef] = []
    clock_domains: list[ClockDomain] = []
    timings: list[PortTiming] = []
    modes: list[Mode] = []
    field_accesses: list[FieldAccess] = []
    extensions: list[TypedExtension] = []


class Event(BaseModel):
    severity: str
    time: int | None = None
    component: str | None = None
    tag: str | None = None
    expected: str | None = None
    actual: str | None = None
    message: str | None = None
    source: Provenance


class WaveSample(BaseModel):
    """`run` and `phase` are optional so pre-run documents keep their meaning; `phase pre` samples strictly before `time`."""

    signal: str
    time: int
    value: str
    run: str | None = None
    phase: Literal["at", "pre"] | None = None
    source: Provenance


class Ticket(BaseModel):
    blame: str
    confidence: float | None = None
    owner: str | None = None
    cluster: str | None = None
    summary: str | None = None
    source: Provenance


class Cluster(BaseModel):
    id: str
    count: int | None = None
    signature: str | None = None
    source: Provenance


class FailSnapshot(BaseModel):
    test: str
    revision: str | None = None
    seed: str | None = None
    stage: str | None = None
    tool: str | None = None
    events: list[Event] = []
    waves: list[WaveSample] = []
    tickets: list[Ticket] = []
    clusters: list[Cluster] = []
    filesets: list[FileSet] = []
    files: list[FileRef] = []
    extensions: list[TypedExtension] = []


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: FindingSeverity = FindingSeverity.WARNING
    description: str
    before: str | int | None = None
    after: str | int | None = None
    sources: list[Provenance] = []
    confidence: float | None = None
    reason_codes: list[str] = []

    register_ref: str | None = None
    field_ref: str | None = None
    register_offset: int | None = None
    register_offset_after: int | None = None
    port_ref: str | None = None
    reset_ref: str | None = None
    candidate_reset_ref: str | None = None

    @property
    def finding_id(self) -> str:
        identity = ":".join(
            str(part)
            for part in (
                self.rule_id,
                self.register_ref,
                self.field_ref,
                self.port_ref,
                self.reset_ref,
                self.candidate_reset_ref,
                self.title,
            )
        )
        return hashlib.sha256(identity.encode()).hexdigest()[:16]

    def __hash__(self) -> int:
        return hash(self.rule_id)


TOF_VERSION = 1

TOF_EXTRACTOR = "tapeout-format@1"


class NodeRef(BaseModel):
    kind: str
    name: str

    @field_validator("kind")
    @classmethod
    def kind_is_identifier(cls, value: str) -> str:
        return require_identifier(value)

    @field_validator("name")
    @classmethod
    def name_is_bareword(cls, value: str) -> str:
        return require_ref_id(value)

    def __str__(self) -> str:
        return f"{self.kind}:{self.name}"


MappingMethod = Literal["name", "metadata", "fingerprint", "explicit"]


class BindCandidate(BaseModel):
    """An `ambiguous` child row: a target still in contention for an unresolved mapping."""

    target: NodeRef
    confidence: float | None = None

    @field_validator("confidence")
    @classmethod
    def confidence_is_probability(cls, value: float | None) -> float | None:
        return None if value is None else require_probability(value)


class Bind(BaseModel):
    source: NodeRef
    target: NodeRef
    relation: str | None = None
    value: int | None = None
    confidence: float | None = None
    trust: BindTrust = BindTrust.CONFIRMED
    producer: str | None = None
    valid_from: str | None = None
    valid_until: str | None = None
    method: MappingMethod | None = None
    run: str | None = None
    observed: tuple[int, int] | None = None
    evidence_ids: list[str] = []
    provenance: Provenance | None = None
    ambiguous: list[BindCandidate] = []

    @field_validator("relation")
    @classmethod
    def relation_known(cls, value: str | None) -> str | None:
        return None if value is None else require_relation(value)

    @field_validator("evidence_ids")
    @classmethod
    def evidence_ids_are_barewords(cls, value: list[str]) -> list[str]:
        return [require_ref_id(v) for v in value]

    @field_validator("observed")
    @classmethod
    def observed_is_ordered(cls, value: tuple[int, int] | None) -> tuple[int, int] | None:
        return None if value is None else require_span(value, "observed")

    @model_validator(mode="after")
    def mapping_fields_are_consistent(self) -> "Bind":
        # Legacy binds keep their old leniency on `confidence`; a bind that declares a mapping `method` is held to [0,1].
        if self.method is not None:
            if self.relation is None:
                raise ValueError("bind with a mapping method requires a relation")
            if self.confidence is not None:
                require_probability(self.confidence)
        if self.observed is not None and self.run is None:
            raise ValueError("bind observed interval requires run")
        if self.run is not None:
            require_ref_id(self.run)
        check_bind_candidates(self)
        return self


def check_bind_candidates(bind: "Bind") -> None:
    if not bind.ambiguous:
        return
    if bind.trust is not BindTrust.PROPOSED:
        raise ValueError("a bind with ambiguous candidates is unresolved and must be trust proposed")
    seen = {str(bind.target)}
    for cand in bind.ambiguous:
        if str(cand.target) in seen:
            raise ValueError(f"ambiguous candidate {cand.target} repeats the bind target or another candidate")
        seen.add(str(cand.target))


class ClaimFact(BaseModel):
    claim_id: str
    subject: str
    predicate: str
    value: str
    validity: str
    evidence_ids: list[str] = []
    ownership: str | None = None
    scope: str | None = None
    revision: str | None = None
    producer: str | None = None
    source: Provenance | None = None

    @field_validator("claim_id")
    @classmethod
    def claim_id_is_bareword(cls, value: str) -> str:
        return require_ref_id(value)

    @field_validator("evidence_ids")
    @classmethod
    def evidence_ids_are_barewords(cls, value: list[str]) -> list[str]:
        return [require_ref_id(v) for v in value]

    @model_validator(mode="after")
    def supported_needs_evidence(self) -> "ClaimFact":
        if self.validity in {"supported", "refuted"} and not self.evidence_ids:
            raise ValueError("validity supported/refuted requires evidence")
        return self


class EvidenceFact(BaseModel):
    """`cite` is the canonical cite text. For wave cites the structured fields are authoritative on emit."""

    evidence_id: str
    provenance: str
    cite: str
    note: str = ""
    wave_signal: str | None = None
    wave_time: int | None = None
    wave_time_hi: int | None = None
    wave_phase: Literal["at", "pre"] | None = None
    run: str | None = None
    parent: str | None = None

    @field_validator("evidence_id")
    @classmethod
    def evidence_id_is_bareword(cls, value: str) -> str:
        return require_ref_id(value)

    @field_validator("parent", "run")
    @classmethod
    def parent_is_bareword(cls, value: str | None) -> str | None:
        return None if value is None else require_ref_id(value)

    @model_validator(mode="after")
    def wave_window_is_ordered(self) -> "EvidenceFact":
        if self.wave_time_hi is not None:
            if self.wave_time is None or self.wave_signal is None:
                raise ValueError("wave window requires wave_signal and wave_time")
            if self.wave_time_hi < self.wave_time:
                raise ValueError(f"wave window hi < lo: {self.wave_time}-{self.wave_time_hi}")
        if self.wave_phase is not None and (self.wave_signal is None or self.wave_time_hi is not None):
            raise ValueError("wave cite phase applies to a point cite (wave <sig> time <t>), not a window")
        return self

    def wave_cite(self) -> str | None:
        if self.wave_signal is None or self.wave_time is None:
            return None
        span = str(self.wave_time) if self.wave_time_hi is None else f"{self.wave_time}-{self.wave_time_hi}"
        phase = "" if self.wave_phase is None else f" phase {self.wave_phase}"
        return f"wave {self.wave_signal} time {span}{phase}"


class CoverageMetric(BaseModel):
    kind: str
    hit: int
    total: int

    @field_validator("kind")
    @classmethod
    def kind_is_identifier(cls, value: str) -> str:
        return require_identifier(value)

    @model_validator(mode="after")
    def hit_within_total(self) -> "CoverageMetric":
        if self.hit < 0 or self.total < 0 or self.hit > self.total:
            raise ValueError(f"coverage metric hit/total must satisfy 0 <= hit <= total, got {self.hit}/{self.total}")
        return self


class ArtifactDigest(BaseModel):
    path: str
    sha256: str

    @field_validator("sha256")
    @classmethod
    def sha256_is_64_hex(cls, value: str) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError(f"sha256 must be 64 hex digits, got {value!r}")
        return value


class CoverageFact(BaseModel):
    """Scoped coverage observation. Counts as evidence: claims and evidence parents may reference `coverage_id`."""

    coverage_id: str
    tool: str
    version: str | None = None
    testbench: str | None = None
    seed: str | None = None
    revision: str | None = None
    file: str
    metrics: list[CoverageMetric] = []
    artifacts: list[ArtifactDigest] = []
    source: Provenance

    @field_validator("coverage_id")
    @classmethod
    def coverage_id_is_bareword(cls, value: str) -> str:
        return require_ref_id(value)

    @field_validator("source")
    @classmethod
    def source_has_line(cls, value: Provenance) -> Provenance:
        if value.line is None:
            raise ValueError("coverage cite requires path:line")
        return value

    @model_validator(mode="after")
    def metric_kinds_unique(self) -> "CoverageFact":
        kinds = [m.kind for m in self.metrics]
        if len(kinds) != len(set(kinds)):
            raise ValueError(f"duplicate coverage metric kind in {kinds}")
        return self


class RegisterAccess(str, Enum):
    READ = "read"
    WRITE = "write"
    READ_WRITE = "read_write"


class RegisterViewFact(BaseModel):
    """A register as one artifact view sees it. `golden` marks the authoritative source view only."""

    regview_id: str
    view: str
    golden: bool = False
    register_ref: str
    field_ref: str | None = None
    offset: int
    bit: int | None = None
    access: RegisterAccess | None = None
    sources: list[Provenance]

    @field_validator("regview_id")
    @classmethod
    def regview_id_is_bareword(cls, value: str) -> str:
        return require_ref_id(value)

    @field_validator("view")
    @classmethod
    def view_is_identifier(cls, value: str) -> str:
        return require_identifier(value)

    @field_validator("sources")
    @classmethod
    def sources_are_lined(cls, value: list[Provenance]) -> list[Provenance]:
        if not value:
            raise ValueError("regview requires at least one @ path:line cite")
        for src in value:
            if src.line is None:
                raise ValueError("regview cite requires path:line")
        return value


class OmittedFact(BaseModel):
    """Manifest row for material a filtered export left out. Never a silent downgrade."""

    ref: NodeRef
    reason: str
    classification: str | None = None


# --------------------------------------------------------------------------- simulation-debug evidence
#
# Rows below are produced by a causal debugging engine and carried by TOF as evidence. TOF validates their
# shape and internal consistency only; it never reads a waveform or elaborates RTL. Rules that span rows
# (id resolution, hop order, memory writers) live in the parser, which knows line numbers.

Phase = Literal["at", "pre"]
Edge = Literal["posedge", "negedge"]
Status = Literal["ok", "partial", "unsupported"]
YesNo = Literal["yes", "no"]
CaptureFormat = Literal["vcd", "fst", "ghw"]
DesignView = Literal["rtl", "netlist"]
DriverKind = Literal[
    "assign",
    "always_ff",
    "always_comb",
    "always_latch",
    "initial",
    "port",
    "cell",
    "const",
    "primary_input",
    "undriven",
    "unresolved",
]
ValueCheck = Literal["ok", "mismatch", "unchecked"]
InputRole = Literal["data", "select", "clock", "reset", "enable", "set", "scan"]
Truth = Literal["true", "false", "unknown"]
TraceBoundary = Literal["decision", "mem", "x", "cdc", "module"]
DivergeAlign = Literal["tick", "handshake"]
DivergeResult = Literal["differs", "identical", "partial"]
RunSide = Literal["a", "b"]
XClass = Literal["real_x", "false_x_pessimism", "unknown"]
Bit = Literal["0", "1"]
ReadDuringWrite = Literal["old", "new", "nochange", "undefined"]
LaneState = Literal["written", "unwritten", "ambiguous"]
SdfCheckKind = Literal["setup", "hold", "recovery", "removal", "width"]
TimeUnit = Literal["fs", "ps", "ns", "us", "ms", "s"]
SdfCorner = Literal["min", "typ", "max"]
TimingResult = Literal["pass", "violation", "unchecked"]

# Driver kinds that are a source construct: their explanation must cite the source line.
SOURCE_DRIVER_KINDS = frozenset({"assign", "always_ff", "always_comb", "always_latch", "initial"})
# Driver kinds with nothing upstream: they carry no inputs and no guards.
LEAF_DRIVER_KINDS = frozenset({"const", "primary_input", "undriven", "unresolved"})


def literal_values(alias) -> tuple[str, ...]:
    return get_args(alias)


def _require_ids(*values: str | None) -> None:
    for v in values:
        if v is not None:
            require_ref_id(v)


def _forbid(row: str, condition: str, **fields) -> None:
    present = [k for k, v in fields.items() if v is not None and v != []]
    if present:
        raise ValueError(f"{row} {condition} forbids {', '.join(present)}")


def _require(row: str, condition: str, **fields) -> None:
    missing = [k for k, v in fields.items() if v is None]
    if missing:
        raise ValueError(f"{row} {condition} requires {', '.join(missing)}")


def _within(tick: int, span: tuple[int, int]) -> bool:
    return span[0] <= tick <= span[1]


class AnalysisRow(BaseModel):
    """Completeness carried by every analysis row.

    `status` absent means the producer did not report completeness; it is never read as `ok`. `truncated <total>`
    means the listed child rows are a prefix of `total`; it requires `status partial`.
    """

    status: Status | None = None
    reason: str | None = None
    truncated: int | None = None
    source: Provenance | None = None

    def listed_rows(self) -> int:
        return 0

    @model_validator(mode="after")
    def completeness_is_consistent(self) -> "AnalysisRow":
        if self.status in {"partial", "unsupported"} and self.reason is None:
            raise ValueError(f"status {self.status} requires reason")
        if self.truncated is not None:
            if self.status != "partial":
                raise ValueError("truncated requires status partial")
            if self.truncated <= self.listed_rows():
                raise ValueError(f"truncated total {self.truncated} must exceed the {self.listed_rows()} rows listed")
        return self


class RunFact(BaseModel):
    """One simulation capture. `window` is the capture's own time bounds in ticks of `timescale`."""

    run_id: str
    capture: ArtifactDigest
    format: CaptureFormat
    timescale: str
    window: tuple[int, int] | None = None
    scope: str | None = None
    simulator: str | None = None
    version: str | None = None
    seed: str | None = None
    design: str | None = None
    source: Provenance | None = None

    @model_validator(mode="after")
    def run_is_consistent(self) -> "RunFact":
        _require_ids(self.run_id, self.design)
        require_timescale(self.timescale)
        if self.window is not None:
            require_span(self.window, "run window")
        if self.version is not None and self.simulator is None:
            raise ValueError("run version requires simulator")
        return self


class DesignFact(BaseModel):
    """The design context a run elaborated: view, top, pinned sources, defines, include dirs, cell libraries."""

    design_id: str
    view: DesignView
    top: str
    artifacts: list[ArtifactDigest]
    defines: list[str] = []
    incdirs: list[str] = []
    celllibs: list[ArtifactDigest] = []
    source: Provenance | None = None

    @model_validator(mode="after")
    def design_is_consistent(self) -> "DesignFact":
        require_ref_id(self.design_id)
        require_identifier(self.top)
        for d in self.defines:
            require_define(d)
        if not self.artifacts:
            raise ValueError("design requires at least one artifact")
        if self.view == "netlist" and not self.celllibs:
            raise ValueError("design view netlist requires at least one celllib")
        return self


class DriverInput(BaseModel):
    signal: str
    bit_slice: tuple[int, int] | None = None
    role: InputRole
    value: str
    tick: int
    phase: Phase
    source: Provenance | None = None

    @model_validator(mode="after")
    def input_is_consistent(self) -> "DriverInput":
        require_slice(self.bit_slice)
        require_four_state(self.value, "input value")
        check_width(self.value, self.bit_slice, "input value")
        return self


class Guard(BaseModel):
    """A condition on the path to an assignment, in source order. `unknown` is an X-valued condition, never false."""

    index: int
    text: str
    truth: Truth
    source: Provenance | None = None


def _check_guard_order(guards: list[Guard]) -> None:
    indices = [g.index for g in guards]
    if any(b <= a for a, b in pairwise(indices)):
        raise ValueError(f"guard indices must be strictly increasing in source order, got {indices}")


class DriverFact(AnalysisRow):
    """One assignment explaining one sampled value. A hop of a trace when `parent` names a trace or driver."""

    driver_id: str
    run: str
    signal: str
    bit_slice: tuple[int, int] | None = None
    tick: int
    phase: Phase
    kind: DriverKind
    value: str
    check: ValueCheck
    computed: str | None = None
    clock: str | None = None
    edge: Edge | None = None
    branch: str | None = None
    dropped: int | None = None
    cell: str | None = None
    celltype: str | None = None
    function: str | None = None
    parent: str | None = None
    end_line: int | None = None
    inputs: list[DriverInput] = []
    guards: list[Guard] = []

    def listed_rows(self) -> int:
        return len(self.inputs) + len(self.guards)

    @model_validator(mode="after")
    def driver_is_consistent(self) -> "DriverFact":
        _require_ids(self.driver_id, self.run, self.parent)
        require_slice(self.bit_slice)
        if self.parent == self.driver_id:
            raise ValueError(f"driver '{self.driver_id}' cannot be its own parent")
        self._check_values()
        self._check_kind()
        self._check_timing()
        _check_guard_order(self.guards)
        return self

    def _check_values(self) -> None:
        require_four_state(self.value, "driver value")
        check_width(self.value, self.bit_slice, "driver value")
        if (self.check == "mismatch") != (self.computed is not None):
            raise ValueError("driver computed value is required when check=mismatch and forbidden otherwise")
        if self.value == MISSING and self.check != "unchecked":
            raise ValueError("driver value missing cannot be checked; use check unchecked")
        if self.computed is None:
            return
        require_four_state(self.computed, "driver computed")
        if self.computed == MISSING:
            raise ValueError("driver computed value cannot be missing")
        if len(self.computed) != len(self.value):
            raise ValueError(f"driver computed {self.computed!r} and value {self.value!r} differ in width")
        if self.computed == self.value:
            raise ValueError("driver check mismatch requires computed to differ from value")

    def _check_kind(self) -> None:
        if self.kind in SOURCE_DRIVER_KINDS and (self.source is None or self.source.line is None):
            raise ValueError(f"driver kind {self.kind} requires an @ path:line source cite")
        if self.kind == "cell":
            _require("driver", "kind cell", cell=self.cell)
        else:
            _forbid("driver", f"kind {self.kind}", cell=self.cell, celltype=self.celltype, function=self.function)
        if self.kind in LEAF_DRIVER_KINDS:
            _forbid("driver", f"kind {self.kind}", inputs=self.inputs, guards=self.guards)

    def _check_timing(self) -> None:
        if (self.clock is None) != (self.edge is None):
            raise ValueError("driver clock and edge are given together or not at all")
        own = phase_key(self.tick, self.phase)
        for inp in self.inputs:
            if phase_key(inp.tick, inp.phase) > own:
                raise ValueError(
                    f"driver input {inp.signal} sampled {inp.phase} {inp.tick} is later than the driven value "
                    f"({self.phase} {self.tick})"
                )
        if self.end_line is not None:
            line = None if self.source is None else self.source.line
            if line is None or self.end_line < line:
                raise ValueError("driver end_line requires an @ path:line cite and must be >= its line")


class TraceCandidate(BaseModel):
    """A signal at a sample point the trace reached but did not expand."""

    signal: str
    bit_slice: tuple[int, int] | None = None
    tick: int
    phase: Phase
    source: Provenance | None = None

    @model_validator(mode="after")
    def candidate_is_consistent(self) -> "TraceCandidate":
        require_slice(self.bit_slice)
        return self


class TraceFact(AnalysisRow):
    """A backward trace from a root sample. Its hops are `driver` rows whose `parent` chain reaches the trace id."""

    trace_id: str
    run: str
    root: str
    bit_slice: tuple[int, int] | None = None
    tick: int
    phase: Phase
    boundary: TraceBoundary
    stop: str
    collapsed: int | None = None
    budget: int | None = None
    candidates: list[TraceCandidate] = []

    def listed_rows(self) -> int:
        return len(self.candidates)

    @model_validator(mode="after")
    def trace_is_consistent(self) -> "TraceFact":
        _require_ids(self.trace_id, self.run)
        require_slice(self.bit_slice)
        require_identifier(self.stop)
        root = phase_key(self.tick, self.phase)
        for cand in self.candidates:
            if phase_key(cand.tick, cand.phase) > root:
                raise ValueError(f"trace candidate {cand.signal} at {cand.tick} is later than the root sample")
        return self


class NoLoadFact(AnalysisRow):
    """Negative causality: why `signal` did not load at the opportunity `edge`. The guards say which conditions blocked it."""

    noload_id: str
    run: str
    signal: str
    bit_slice: tuple[int, int] | None = None
    site: str
    edge_tick: int
    clock: str | None = None
    edge: Edge | None = None
    failed: int
    passed: int
    unknown: int
    total: int
    distance: int | None = None
    blocking: int | None = None
    guards: list[Guard] = []

    def listed_rows(self) -> int:
        return len(self.guards)

    @model_validator(mode="after")
    def noload_is_consistent(self) -> "NoLoadFact":
        _require_ids(self.noload_id, self.run, self.site)
        require_slice(self.bit_slice)
        _check_guard_order(self.guards)
        if (self.clock is None) != (self.edge is None):
            raise ValueError("noload clock and edge are given together or not at all")
        self._check_counts()
        self._check_rows()
        return self

    def _check_counts(self) -> None:
        if self.failed + self.passed + self.unknown != self.total:
            raise ValueError(
                f"noload failed+passed+unknown must equal total, got {self.failed}+{self.passed}+{self.unknown} "
                f"!= {self.total}"
            )
        if self.failed + self.unknown == 0:
            raise ValueError(
                "noload with every guard passed does not explain a missing load; failed+unknown must be >= 1"
            )
        if self.unknown == 0 and self.distance != self.failed:
            raise ValueError(f"noload distance must equal failed ({self.failed}) when unknown=0")
        if self.unknown > 0 and self.distance is not None:
            raise ValueError("noload distance must be absent when unknown > 0")
        if self.blocking is not None and self.failed == 0:
            raise ValueError("noload blocking guard requires failed >= 1")

    def _check_rows(self) -> None:
        tally = {t: sum(1 for g in self.guards if g.truth == t) for t in ("false", "true", "unknown")}
        declared = {"false": self.failed, "true": self.passed, "unknown": self.unknown}
        complete = self.truncated is None
        for truth, count in tally.items():
            if (complete and count != declared[truth]) or count > declared[truth]:
                raise ValueError(f"noload guard rows with truth {truth} ({count}) disagree with the declared count")
        if self.blocking is None:
            return
        listed = {g.index: g.truth for g in self.guards}
        if complete and listed.get(self.blocking) != "false":
            raise ValueError(f"noload blocking {self.blocking} must name a listed guard with truth false")
        earlier = [i for i, t in listed.items() if t == "false" and i < self.blocking]
        if earlier:
            raise ValueError(
                f"noload blocking {self.blocking} is not the first failed guard; guard {earlier[0]} fails first"
            )


class DivergeOnly(BaseModel):
    """A signal present in only one of the two captures."""

    side: RunSide
    signal: str
    source: Provenance | None = None


class DivergenceFact(AnalysisRow):
    """First divergence between two runs, or the coverage over which none was found."""

    diverge_id: str
    a: str
    b: str
    align: DivergeAlign
    signal: str | None = None
    bit_slice: tuple[int, int] | None = None
    tick: int | None = None
    a_tick: int | None = None
    b_tick: int | None = None
    transfer: int | None = None
    a_events: int | None = None
    b_events: int | None = None
    a_value: str | None = None
    b_value: str | None = None
    result: DivergeResult
    window: tuple[int, int] | None = None
    a_bounds: tuple[int, int]
    b_bounds: tuple[int, int]
    signal_count: int
    only: list[DivergeOnly] = []

    def listed_rows(self) -> int:
        return len(self.only)

    @model_validator(mode="after")
    def divergence_is_consistent(self) -> "DivergenceFact":
        _require_ids(self.diverge_id, self.a, self.b)
        require_slice(self.bit_slice)
        if self.a == self.b:
            raise ValueError("diverge a and b must be different runs")
        require_span(self.a_bounds, "diverge a_bounds")
        require_span(self.b_bounds, "diverge b_bounds")
        if self.signal_count < 1:
            raise ValueError("diverge signal_count must be >= 1")
        self._check_result()
        if self.align == "tick":
            self._check_tick_mode()
        else:
            self._check_handshake_mode()
        if self.result == "identical":
            self._check_full_coverage()
        return self

    def _check_result(self) -> None:
        if self.result != "differs":
            _forbid(
                "diverge",
                f"result {self.result}",
                tick=self.tick,
                a_tick=self.a_tick,
                b_tick=self.b_tick,
                transfer=self.transfer,
                a_value=self.a_value,
                b_value=self.b_value,
            )
            if self.result == "partial" and self.reason is None:
                raise ValueError("diverge result partial requires reason")
            return
        _require("diverge", "result differs", signal=self.signal, a_value=self.a_value, b_value=self.b_value)
        require_four_state(self.a_value, "diverge a_value")
        require_four_state(self.b_value, "diverge b_value")
        check_width(self.a_value, self.bit_slice, "diverge a_value")
        check_width(self.b_value, self.bit_slice, "diverge b_value")
        if self.a_value == self.b_value:
            raise ValueError("diverge result differs requires a_value != b_value")
        if MISSING not in (self.a_value, self.b_value) and len(self.a_value) != len(self.b_value):
            raise ValueError("diverge a_value and b_value differ in width")

    def _check_tick_mode(self) -> None:
        _forbid(
            "diverge",
            "align tick",
            a_tick=self.a_tick,
            b_tick=self.b_tick,
            transfer=self.transfer,
            a_events=self.a_events,
            b_events=self.b_events,
        )
        _require("diverge", "align tick", window=self.window)
        require_span(self.window, "diverge window")
        lo, hi = self.window
        for name, (blo, bhi) in (("a_bounds", self.a_bounds), ("b_bounds", self.b_bounds)):
            if not (blo <= lo and hi <= bhi):
                raise ValueError(f"diverge window {lo}-{hi} lies outside {name} {blo}-{bhi}")
        if self.result == "differs":
            _require("diverge", "result differs with align tick", tick=self.tick)
            if not _within(self.tick, self.window):
                raise ValueError(f"diverge tick {self.tick} lies outside window {lo}-{hi}")

    def _check_handshake_mode(self) -> None:
        _forbid("diverge", "align handshake", tick=self.tick, window=self.window)
        _require("diverge", "align handshake", a_events=self.a_events, b_events=self.b_events)
        if self.result != "differs":
            return
        _require(
            "diverge",
            "result differs with align handshake",
            a_tick=self.a_tick,
            b_tick=self.b_tick,
            transfer=self.transfer,
        )
        if not _within(self.a_tick, self.a_bounds) or not _within(self.b_tick, self.b_bounds):
            raise ValueError("diverge a_tick/b_tick must lie inside a_bounds/b_bounds")
        if self.transfer >= max(self.a_events, self.b_events):
            raise ValueError(f"diverge transfer {self.transfer} is beyond both runs' event counts")

    def _check_full_coverage(self) -> None:
        gaps = []
        if self.only:
            gaps.append("signals present in only one run")
        if self.status in {"partial", "unsupported"}:
            gaps.append(f"status {self.status}")
        if self.align == "tick" and not (self.window == self.a_bounds == self.b_bounds):
            gaps.append("window does not equal both capture bounds")
        if self.align == "handshake" and self.a_events != self.b_events:
            gaps.append("a_events != b_events")
        if gaps:
            raise ValueError(f"diverge result identical requires full coverage: {'; '.join(gaps)}")


def _check_pairs(pairs: list[tuple[str, str]], label: str, binary: bool) -> None:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError(f"{label} repeats a name in {keys}")
    for k, v in pairs:
        if not k or not v or any(c in k + v for c in ',= \t"'):
            raise ValueError(f"{label} pair {k}={v} must be name=value without ',', '=', spaces or quotes")
        if binary:
            require_bits(v, f"{label} {k}")


class XWitness(BaseModel):
    """One assignment to the X cut points and the bit it yields. Two witnesses yielding 0 and 1 prove a real X."""

    ordinal: int
    yields: Bit
    assign: list[tuple[str, str]]
    source: Provenance | None = None

    @model_validator(mode="after")
    def witness_is_consistent(self) -> "XWitness":
        if self.ordinal not in (1, 2):
            raise ValueError(f"xclass witness ordinal must be 1 or 2, got {self.ordinal}")
        if not self.assign:
            raise ValueError("xclass witness requires at least one cut=value assignment")
        _check_pairs(self.assign, "xclass witness", binary=True)
        return self


class XClassFact(AnalysisRow):
    """Classification of one X bit: a real X, an X that is simulator pessimism (with the proven value), or unknown."""

    xclass_id: str
    run: str
    signal: str
    bit_slice: tuple[int, int] | None = None
    bit: int
    tick: int
    phase: Phase
    x_class: XClass
    proven: Bit | None = None
    cuts: int | None = None
    nodes: int | None = None
    vars: int | None = None
    seed: str | None = None
    limits: list[tuple[str, str]] = []
    witnesses: list[XWitness] = []

    @model_validator(mode="after")
    def xclass_is_consistent(self) -> "XClassFact":
        _require_ids(self.xclass_id, self.run)
        require_slice(self.bit_slice)
        if self.bit_slice is not None and not self.bit_slice[1] <= self.bit <= self.bit_slice[0]:
            raise ValueError(f"xclass bit {self.bit} lies outside slice [{self.bit_slice[0]}:{self.bit_slice[1]}]")
        _check_pairs(self.limits, "xclass limits", binary=False)
        if (self.x_class == "false_x_pessimism") != (self.proven is not None):
            raise ValueError("xclass proven value is required for false_x_pessimism and forbidden otherwise")
        if self.x_class == "unknown" and self.reason is None:
            raise ValueError("xclass class unknown requires reason")
        self._check_witnesses()
        return self

    def _check_witnesses(self) -> None:
        if self.x_class != "real_x":
            _forbid("xclass", f"class {self.x_class}", witnesses=self.witnesses)
            return
        if sorted(w.ordinal for w in self.witnesses) != [1, 2]:
            raise ValueError("xclass class real_x requires exactly two witnesses, ordinals 1 and 2")
        if self.witnesses[0].yields == self.witnesses[1].yields:
            raise ValueError("xclass real_x witnesses must yield different values")


class MemReadFact(AnalysisRow):
    """A memory read as recorded in the capture and as rebuilt from its writers (`memwrite` rows naming this read)."""

    memread_id: str
    run: str
    signal: str
    tick: int
    phase: Phase
    accept: int
    address: int
    latency: int
    rdw: ReadDuringWrite | None = None
    recorded: str
    rebuilt: str | None = None
    check: ValueCheck

    @model_validator(mode="after")
    def memread_is_consistent(self) -> "MemReadFact":
        _require_ids(self.memread_id, self.run)
        if self.accept > self.tick:
            raise ValueError(f"memread accept {self.accept} is after the data tick {self.tick}")
        require_four_state(self.recorded, "memread recorded")
        if self.recorded == MISSING and self.check != "unchecked":
            raise ValueError("memread recorded missing cannot be checked; use check unchecked")
        if self.rebuilt is not None:
            self._check_rebuilt()
        elif self.check != "unchecked":
            raise ValueError(f"memread check {self.check} requires rebuilt")
        return self

    def _check_rebuilt(self) -> None:
        require_four_state(self.rebuilt, "memread rebuilt")
        if self.rebuilt == MISSING:
            raise ValueError("memread rebuilt cannot be missing; omit it and use check unchecked")
        if self.recorded != MISSING and len(self.recorded) != len(self.rebuilt):
            raise ValueError("memread recorded and rebuilt differ in width")
        if self.check == "ok" and self.recorded != self.rebuilt:
            raise ValueError("memread check ok requires recorded == rebuilt")
        if self.check == "mismatch" and self.recorded == self.rebuilt:
            raise ValueError("memread check mismatch requires recorded != rebuilt")


class MemWriteFact(AnalysisRow):
    """The writer of one lane of a read. `unwritten` and `ambiguous` lanes are explicit rows, never silence."""

    memwrite_id: str
    read: str
    run: str
    lane: int
    state: LaneState
    port: str | None = None
    edge_tick: int | None = None
    address: int | None = None
    data: str | None = None
    alias: YesNo | None = None

    @model_validator(mode="after")
    def memwrite_is_consistent(self) -> "MemWriteFact":
        _require_ids(self.memwrite_id, self.read, self.run)
        if self.data is not None:
            require_four_state(self.data, "memwrite data")
        if self.state == "written":
            _require(
                "memwrite",
                "state written",
                port=self.port,
                edge_tick=self.edge_tick,
                address=self.address,
                data=self.data,
            )
        if self.state == "unwritten":
            _forbid(
                "memwrite",
                "state unwritten",
                port=self.port,
                edge_tick=self.edge_tick,
                address=self.address,
                data=self.data,
                alias=self.alias,
            )
        return self


def _check_timing_values(row: str, **values: str | None) -> None:
    for name, value in values.items():
        if value is not None:
            require_decimal(value, f"{row} {name}")


class SdfCheckFact(AnalysisRow):
    """One SDF timing check observed in a run. `slack = separation - limit`, signed; `unchecked` is never a pass."""

    sdfcheck_id: str
    run: str
    check: SdfCheckKind
    instance: str
    pin: str
    ref_pin: str | None = None
    ref_tick: int
    data_tick: int
    separation: str | None = None
    limit: str
    slack: str | None = None
    unit: TimeUnit
    corner: SdfCorner
    sdf: ArtifactDigest
    result: TimingResult

    @model_validator(mode="after")
    def sdfcheck_is_consistent(self) -> "SdfCheckFact":
        _require_ids(self.sdfcheck_id, self.run)
        _check_timing_values("sdfcheck", separation=self.separation, limit=self.limit, slack=self.slack)
        if (self.check == "width") == (self.ref_pin is not None):
            raise ValueError("sdfcheck ref_pin is required for setup/hold/recovery/removal and forbidden for width")
        if self.result == "unchecked":
            _forbid("sdfcheck", "result unchecked", separation=self.separation, slack=self.slack)
            if self.reason is None:
                raise ValueError("sdfcheck result unchecked requires reason")
            return self
        _require("sdfcheck", f"result {self.result}", separation=self.separation, slack=self.slack)
        slack = Decimal(self.slack)
        if slack != Decimal(self.separation) - Decimal(self.limit):
            raise ValueError(f"sdfcheck slack {self.slack} != separation {self.separation} - limit {self.limit}")
        if (self.result == "pass") != (slack >= 0):
            raise ValueError(f"sdfcheck result {self.result} contradicts slack {self.slack}")
        return self


class SdfArcFact(AnalysisRow):
    """One annotated propagation arc and the delay observed across it in a run."""

    sdfarc_id: str
    run: str
    instance: str
    from_pin: str
    to_pin: str
    edge: Edge | None = None
    in_tick: int
    out_tick: int | None = None
    delay: str
    observed: str | None = None
    unit: TimeUnit
    corner: SdfCorner
    sdf: ArtifactDigest
    result: ValueCheck

    @model_validator(mode="after")
    def sdfarc_is_consistent(self) -> "SdfArcFact":
        _require_ids(self.sdfarc_id, self.run)
        _check_timing_values("sdfarc", delay=self.delay, observed=self.observed)
        if self.out_tick is not None and self.out_tick < self.in_tick:
            raise ValueError(f"sdfarc out_tick {self.out_tick} is before in_tick {self.in_tick}")
        if self.result == "unchecked":
            _forbid("sdfarc", "result unchecked", out_tick=self.out_tick, observed=self.observed)
            if self.reason is None:
                raise ValueError("sdfarc result unchecked requires reason")
            return self
        _require("sdfarc", f"result {self.result}", out_tick=self.out_tick, observed=self.observed)
        if (self.result == "ok") != (Decimal(self.observed) == Decimal(self.delay)):
            raise ValueError(f"sdfarc result {self.result} contradicts observed {self.observed} vs delay {self.delay}")
        return self


class QueryMatch(BaseModel):
    tick: int
    value: str
    source: Provenance | None = None

    @field_validator("value")
    @classmethod
    def value_is_four_state(cls, value: str) -> str:
        return require_four_state(value, "query match value")


class QueryTransition(BaseModel):
    from_state: str
    to_state: str
    first: int
    count: int
    source: Provenance | None = None


class QueryObligation(BaseModel):
    start: int
    deadline: int
    source: Provenance | None = None


class QueryFact(AnalysisRow):
    """Result of a temporal query over one run: listed matches, or an aggregate, plus obligation outcomes."""

    query_id: str
    run: str
    expr: str
    window: tuple[int, int]
    clock: str | None = None
    edge: Edge | None = None
    count: int | None = None
    uncertain: YesNo | None = None
    matches: list[QueryMatch] = []
    transitions: list[QueryTransition] = []
    violations: list[QueryObligation] = []
    pending: list[QueryObligation] = []

    def listed_rows(self) -> int:
        return len(self.matches)

    @model_validator(mode="after")
    def query_is_consistent(self) -> "QueryFact":
        _require_ids(self.query_id, self.run)
        require_span(self.window, "query window")
        if (self.clock is None) != (self.edge is None):
            raise ValueError("query clock and edge are given together or not at all")
        if self.matches:
            _forbid("query", "with match rows", count=self.count, transitions=self.transitions)
        self._check_ticks()
        return self

    def _check_ticks(self) -> None:
        lo, hi = self.window
        ticks = [m.tick for m in self.matches]
        if any(not lo <= t <= hi for t in ticks) or any(b <= a for a, b in pairwise(ticks)):
            raise ValueError(f"query match ticks must be strictly increasing inside window {lo}-{hi}, got {ticks}")
        for tr in self.transitions:
            if not lo <= tr.first <= hi or tr.count < 1:
                raise ValueError(
                    f"query transition {tr.from_state}->{tr.to_state} needs first in window and count >= 1"
                )
        for ob in self.violations:
            if not lo <= ob.start <= ob.deadline <= hi:
                raise ValueError(
                    f"query violation {ob.start}-{ob.deadline} must satisfy {lo} <= start <= deadline <= {hi}"
                )
        for ob in self.pending:
            if not lo <= ob.start <= hi or ob.deadline <= hi:
                raise ValueError(f"query pending {ob.start}-{ob.deadline} must start in window and end after {hi}")


# Measurement kinds. A fixed-unit key carries its SI unit as a suffix (`_s` seconds, `_v`, `_a`, `_um`, `_f`, `_ohm`,
# `_siemens`); a key whose unit varies (`analog.shift delta`) is paired with an explicit `unit` key.
MEASURE_UNITS = ("s", "V", "A", "um", "F", "ohm", "Hz", "W", "siemens")


def _measure_num(v: str) -> None:
    require_decimal(v, "measure value")


def _measure_uint(v: str) -> None:
    if not v.isdigit():
        raise ValueError(f"measure value must be a non-negative integer, got {v!r}")


def _measure_names(v: str) -> None:
    if not v or any(not part for part in v.split(",")):
        raise ValueError(f"measure list must be comma-separated non-empty names, got {v!r}")


def _measure_codes(v: str) -> None:
    pairs = []
    for part in v.split(","):
        name, sep, bits = part.partition("=")
        if not sep:
            raise ValueError(f"measure codes must be name=bits pairs, got {part!r}")
        pairs.append((name, bits))
    _check_pairs(pairs, "measure codes", binary=True)


def _measure_bbox(v: str) -> None:
    parts = v.split(",")
    if len(parts) != 4:
        raise ValueError(f"measure bbox_um must be x0,y0,x1,y1, got {v!r}")
    for p in parts:
        require_decimal(p, "measure bbox_um")
    x0, y0, x1, y1 = (Decimal(p) for p in parts)
    if x1 < x0 or y1 < y0:
        raise ValueError(f"measure bbox_um must satisfy x0 <= x1 and y0 <= y1, got {v!r}")


def _measure_enum(*allowed: str):
    def check(v: str) -> None:
        if v not in allowed:
            raise ValueError(f"measure value {v!r} must be one of {', '.join(allowed)}")

    return check


def _measure_atom(v: str) -> None:
    if not v:
        raise ValueError("measure value must not be empty")


def _measure_ident(v: str) -> None:
    require_identifier(v)


def _extra_ms_edge(values: dict[str, str]) -> None:
    lo, hi = values.get("meta_lo_s"), values.get("meta_hi_s")
    if (lo is None) != (hi is None):
        raise ValueError("measure ms.edge meta_lo_s and meta_hi_s are given together")
    if lo is not None and Decimal(lo) > Decimal(hi):
        raise ValueError("measure ms.edge meta_lo_s must be <= meta_hi_s")
    censored = values["censored"].split(",") if "censored" in values else []
    for key in censored:
        if key not in values or key in {"event", "censored", "codes"}:
            raise ValueError(f"measure ms.edge censored names {key!r}, which is not a measured key of this row")


def _extra_shift(values: dict[str, str]) -> None:
    if values["from"] == values["to"]:
        raise ValueError("measure analog.shift from and to must be different corners")


def _extra_lvs(values: dict[str, str]) -> None:
    if "layout" not in values and "schematic" not in values:
        raise ValueError("measure lvs.mismatch requires layout or schematic")


def _extra_pex(values: dict[str, str]) -> None:
    if "cap_f" not in values and "res_ohm" not in values:
        raise ValueError("measure pex.attribution requires cap_f or res_ohm")
    if "share" in values and not Decimal(0) <= Decimal(values["share"]) <= Decimal(1):
        raise ValueError("measure pex.attribution share must be in [0,1]")


def _extra_drc(values: dict[str, str]) -> None:
    if int(values["markers"]) < 1:
        raise ValueError("measure layout.drc_cluster markers must be >= 1")


def _extra_sta(values: dict[str, str]) -> None:
    for key in ("cell_delay_s", "net_delay_s"):
        if key in values and Decimal(values[key]) < 0:
            raise ValueError(f"measure sta.path {key} must be >= 0")


@dataclass(frozen=True)
class MeasureKind:
    """Schema for one registered measurement kind: key -> (checker, required), plus row-level rules."""

    keys: dict[str, tuple[Callable[[str], None], bool]]
    corner: Literal["required", "optional", "forbidden"] = "optional"
    artifact: Literal["required", "optional"] = "optional"
    extra: Callable[[dict[str, str]], None] | None = None


MEASURE_KINDS: dict[str, MeasureKind] = {
    "analog.op": MeasureKind(
        keys={
            "region": (_measure_enum("cutoff", "subthreshold", "triode", "saturation", "breakdown"), True),
            "id_a": (_measure_num, False),
            "vgs_v": (_measure_num, False),
            "vds_v": (_measure_num, False),
            "vth_v": (_measure_num, False),
            "vdsat_v": (_measure_num, False),
            "gm_siemens": (_measure_num, False),
            "headroom": (_measure_enum("ok", "low"), False),
        },
        corner="required",
    ),
    "analog.shift": MeasureKind(
        keys={
            "param": (_measure_ident, True),
            "from": (_measure_atom, True),
            "to": (_measure_atom, True),
            "delta": (_measure_num, True),
            "unit": (_measure_enum(*MEASURE_UNITS), True),
        },
        corner="forbidden",
        extra=_extra_shift,
    ),
    "ms.edge": MeasureKind(
        keys={
            "event": (_measure_atom, True),
            "t_s": (_measure_num, True),
            "diff_v": (_measure_num, False),
            "kickback_v": (_measure_num, False),
            "settling_error_v": (_measure_num, False),
            "meta_lo_s": (_measure_num, False),
            "meta_hi_s": (_measure_num, False),
            "censored": (_measure_names, False),
            "codes": (_measure_codes, False),
        },
        extra=_extra_ms_edge,
    ),
    "layout.drc_cluster": MeasureKind(
        keys={
            "rules": (_measure_names, True),
            "bbox_um": (_measure_bbox, True),
            "markers": (_measure_uint, True),
        },
        artifact="required",
        extra=_extra_drc,
    ),
    "sta.path": MeasureKind(
        keys={
            "endpoint": (_measure_atom, True),
            "startpoint": (_measure_atom, False),
            "slack_s": (_measure_num, True),
            "cell_delay_s": (_measure_num, False),
            "net_delay_s": (_measure_num, False),
        },
        extra=_extra_sta,
    ),
    "lvs.mismatch": MeasureKind(
        keys={
            "type": (_measure_enum("net", "device", "port", "property"), True),
            "layout": (_measure_atom, False),
            "schematic": (_measure_atom, False),
        },
        artifact="required",
        extra=_extra_lvs,
    ),
    "pex.attribution": MeasureKind(
        keys={
            "cap_f": (_measure_num, False),
            "res_ohm": (_measure_num, False),
            "share": (_measure_num, False),
            "layer": (_measure_atom, False),
            "coupled_to": (_measure_atom, False),
        },
        artifact="required",
        extra=_extra_pex,
    ),
}

# Unregistered kinds are namespaced `x.<vendor>.<name>` (an experimental facet); their keys are carried unchecked.
_EXTENSION_KIND_RE = re.compile(r"^x\.[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_.]*$")


class MeasureFact(AnalysisRow):
    """A scoped analog or physical observation: `kind` selects the key schema; values keep the bytes they were given."""

    measure_id: str
    kind: str
    subject: str
    run: str | None = None
    corner: str | None = None
    values: list[tuple[str, str]] = []
    artifacts: list[ArtifactDigest] = []

    @model_validator(mode="after")
    def measure_is_consistent(self) -> "MeasureFact":
        _require_ids(self.measure_id, self.run)
        keys = [k for k, _ in self.values]
        for k in keys:
            require_identifier(k)
        if len(keys) != len(set(keys)):
            raise ValueError(f"measure repeats a key in {keys}")
        schema = MEASURE_KINDS.get(self.kind)
        if schema is None:
            if not _EXTENSION_KIND_RE.match(self.kind):
                raise ValueError(f"unknown measure kind {self.kind!r}; extension kinds are x.<vendor>.<name>")
            return self
        self._check_schema(schema, dict(self.values))
        return self

    def _check_schema(self, schema: MeasureKind, values: dict[str, str]) -> None:
        for key, value in values.items():
            if key not in schema.keys:
                raise ValueError(f"measure {self.kind} does not define key {key!r}")
            schema.keys[key][0](value)
        missing = [k for k, (_, req) in schema.keys.items() if req and k not in values]
        if missing:
            raise ValueError(f"measure {self.kind} missing required key(s) {', '.join(missing)}")
        if schema.corner == "required" and self.corner is None:
            raise ValueError(f"measure {self.kind} requires corner")
        if schema.corner == "forbidden" and self.corner is not None:
            raise ValueError(f"measure {self.kind} forbids corner (use from/to)")
        if schema.artifact == "required" and not self.artifacts:
            raise ValueError(f"measure {self.kind} requires an artifact")
        if schema.extra is not None:
            schema.extra(values)


class TapeoutDocument(BaseModel):
    version: int = TOF_VERSION
    subject_kind: str
    subject_name: str | None = None
    revision: str | None = None
    top: str | None = None
    ip: IpSnapshot | None = None
    soc: SocSnapshot | None = None
    fail: FailSnapshot | None = None
    binds: list[Bind] = []
    findings: list[Finding] = []
    claims: list[ClaimFact] = []
    evidence: list[EvidenceFact] = []
    coverage: list[CoverageFact] = []
    regviews: list[RegisterViewFact] = []
    omitted: list[OmittedFact] = []
    runs: list[RunFact] = []
    designs: list[DesignFact] = []
    traces: list[TraceFact] = []
    drivers: list[DriverFact] = []
    noloads: list[NoLoadFact] = []
    divergences: list[DivergenceFact] = []
    xclasses: list[XClassFact] = []
    memreads: list[MemReadFact] = []
    memwrites: list[MemWriteFact] = []
    sdfchecks: list[SdfCheckFact] = []
    sdfarcs: list[SdfArcFact] = []
    queries: list[QueryFact] = []
    measures: list[MeasureFact] = []
