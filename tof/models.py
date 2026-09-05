import hashlib
import re
from enum import Enum

from pydantic import BaseModel, field_validator, model_validator

# Object ids are barewords: any run without whitespace or '"'. They are never quoted on emit.
_REF_ID_RE = re.compile(r'^[^\s"]+$')


def require_ref_id(value: str) -> str:
    if not _REF_ID_RE.match(value) or value == "@":
        raise ValueError(f"id must be a bareword without whitespace or '\"', got {value!r}")
    return value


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
    CONFIRMED = "confirmed"
    PROPOSED = "proposed"


class NodeKind(str, Enum):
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
    signal: str
    time: int
    value: str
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
    seed: str | None = None
    stage: str | None = None
    tool: str | None = None
    events: list[Event] = []
    waves: list[WaveSample] = []
    tickets: list[Ticket] = []
    clusters: list[Cluster] = []
    filesets: list[FileSet] = []
    files: list[FileRef] = []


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
    kind: NodeKind
    name: str

    def __str__(self) -> str:
        return f"{self.kind.value}:{self.name}"


class Bind(BaseModel):
    source: NodeRef
    target: NodeRef
    value: int | None = None
    confidence: float | None = None
    trust: BindTrust = BindTrust.CONFIRMED
    provenance: Provenance | None = None


class ClaimFact(BaseModel):
    claim_id: str
    subject: str
    predicate: str
    value: str
    validity: str
    evidence_ids: list[str] = []
    ownership: str | None = None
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
    evidence_id: str
    provenance: str
    cite: str
    note: str = ""
    wave_signal: str | None = None
    wave_time: int | None = None

    @field_validator("evidence_id")
    @classmethod
    def evidence_id_is_bareword(cls, value: str) -> str:
        return require_ref_id(value)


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
