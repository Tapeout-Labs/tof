"""Typed models for the Tapeout Object Format (.tapeout).

All models are self-contained — no external dependencies beyond pydantic.
"""

import hashlib
from enum import Enum

from pydantic import BaseModel


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------


class Provenance(BaseModel):
    """Tracks the exact source of an extracted fact."""

    artifact: str
    line: int | None = None
    revision: str | None = None
    extractor: str

    def __str__(self) -> str:
        if self.line is not None:
            return f"{self.artifact}:{self.line}"
        return self.artifact


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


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


class FindingStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    PROPOSED = "PROPOSED"
    UNKNOWN = "UNKNOWN"


class FindingSeverity(str, Enum):
    BLOCKING = "blocking"
    WARNING = "warning"
    INFO = "info"


class BindTrust(str, Enum):
    """Trust tier of a bind statement."""

    CONFIRMED = "confirmed"
    PROPOSED = "proposed"


class NodeKind(str, Enum):
    """Artifact kinds addressable in bind statements."""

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


# ---------------------------------------------------------------------------
# Hardware artifact models
# ---------------------------------------------------------------------------


class Port(BaseModel):
    """A module port with direction and width."""

    name: str
    direction: PortDirection
    width: int = 1
    width_unresolved: bool = False
    interface_type: str | None = None
    modport: str | None = None
    bus: str | None = None
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Port):
            return False
        return self.name == other.name


class Enumeration(BaseModel):
    """A named value within a register field (state machine state, mode selector, etc)."""

    name: str
    value: int
    description: str | None = None
    source: Provenance | None = None


class Field(BaseModel):
    """A register field with bit range and access properties."""

    name: str
    lsb: int
    width: int
    sw_access: AccessType = AccessType.RW
    hw_access: AccessType = AccessType.NA
    reset: int | None = None
    enumerations: list[Enumeration] = []
    source: Provenance

    @property
    def msb(self) -> int:
        return self.lsb + self.width - 1


class Register(BaseModel):
    """A memory-mapped register containing fields."""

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
        """The full register reset value: every field's reset OR-ed at its bit position."""
        word = 0
        for f in self.fields:
            if f.reset is not None:
                word |= (f.reset & ((1 << f.width) - 1)) << f.lsb
        return word


class Clock(BaseModel):
    """A clock signal."""

    name: str
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)


class Reset(BaseModel):
    """A reset signal with polarity."""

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
    """An interrupt signal with optional routing destination."""

    name: str
    width: int = 1
    destination: str | None = None
    cpu_irq: int | None = None
    identity_evidence: str = "name_token"
    source: Provenance

    def __hash__(self) -> int:
        return hash(self.name)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Interrupt):
            return False
        return self.name == other.name


class Parameter(BaseModel):
    """A module parameter with its default value."""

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
    """A named port connection in a module instantiation."""

    port_name: str | None = None
    net_expr: str | None = None


class ModuleInstantiation(BaseModel):
    """A module instantiation found in a wrapper/SoC file."""

    module_name: str
    instance_name: str
    connections: list[PortConnection] = []
    connection_style: ConnectionStyle = ConnectionStyle.NAMED
    source: Provenance


class IpInstance(BaseModel):
    """A sub-module instantiation found inside an IP module."""

    module_name: str
    instance_name: str
    parameter_overrides: dict[str, str] = {}
    source: Provenance


class AddressRegion(BaseModel):
    """An address region allocated to an IP or peripheral."""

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
    """A named bus interface grouping related ports under a protocol."""

    name: str
    protocol: str
    direction: BusDirection
    base: int | None = None
    size: int | None = None
    source: Provenance


# ---------------------------------------------------------------------------
# SoC integration models
# ---------------------------------------------------------------------------


class FirmwareDefine(BaseModel):
    """A #define from a firmware header."""

    name: str
    value: int | str
    source: Provenance


class AssertionRef(BaseModel):
    """A reference to an assertion or property in DV collateral."""

    name: str
    referenced_signals: list[str] = []
    expected_values: dict[str, int | str] = {}
    source: Provenance


class InterruptMapping(BaseModel):
    """An interrupt routing entry."""

    signal: str
    cpu_irq: int
    source: Provenance


class VerificationPlanItem(BaseModel):
    """A structured entry from a verification plan CSV."""

    item_id: str
    description: str
    referenced_signals: list[str] = []
    referenced_registers: list[str] = []
    source: Provenance


# ---------------------------------------------------------------------------
# Snapshot models
# ---------------------------------------------------------------------------


class IpSnapshot(BaseModel):
    """Complete typed snapshot of an IP revision."""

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
    sources: list[str] = []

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
    """Snapshot of SoC integration artifacts."""

    wrapper_ports: list[Port] = []
    wrapper_resets: list[Reset] = []
    instantiations: list[ModuleInstantiation] = []
    interrupt_map: list[InterruptMapping] = []
    firmware_defines: list[FirmwareDefine] = []
    assertions: list[AssertionRef] = []
    verification_plan_items: list[VerificationPlanItem] = []
    address_regions: list[AddressRegion] = []
    registers: list[Register] = []
    sources: list[str] = []


# ---------------------------------------------------------------------------
# Finding model
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """A single finding from the review process."""

    rule_id: str
    title: str
    status: FindingStatus
    severity: FindingSeverity = FindingSeverity.WARNING
    description: str
    before: str | int | None = None
    after: str | int | None = None
    sources: list[Provenance] = []
    confidence: float | None = None
    reason_codes: list[str] = []
    requires_human_review: bool = False

    register_ref: str | None = None
    field_ref: str | None = None
    block_path: str | None = None
    register_offset: int | None = None
    register_offset_after: int | None = None
    port_ref: str | None = None
    reset_ref: str | None = None
    candidate_reset_ref: str | None = None

    @property
    def finding_id(self) -> str:
        """Stable hash of structural identity."""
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


# ---------------------------------------------------------------------------
# TOF document models
# ---------------------------------------------------------------------------

TOF_VERSION = 1

TOF_EXTRACTOR = "tapeout-format@1"


class NodeRef(BaseModel):
    """A typed reference to an artifact: kind:dotted.name."""

    kind: NodeKind
    name: str

    def __str__(self) -> str:
        return f"{self.kind.value}:{self.name}"


class Bind(BaseModel):
    """An explicit cross-artifact relationship with a trust tier."""

    source: NodeRef
    target: NodeRef
    value: int | None = None
    confidence: float | None = None
    trust: BindTrust = BindTrust.CONFIRMED
    provenance: Provenance | None = None


class TapeoutDocument(BaseModel):
    """A parsed .tapeout document: header + facts + binds + findings."""

    version: int = TOF_VERSION
    subject_kind: str
    subject_name: str | None = None
    revision: str | None = None
    top: str | None = None
    ip: IpSnapshot | None = None
    soc: SocSnapshot | None = None
    binds: list[Bind] = []
    findings: list[Finding] = []
