from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from enum import Enum
from main.core.host import MyHost
from main.core.risk_assessor import VulnerabilityScanResult


@dataclass(frozen=True)
class DecisionPoint:
    """
    One SSVC decision point with its values ordered from low to high.
    """
    id: str  # 'ssvc:E:1.1.0'
    name: str  # 'Exploitation'
    values: tuple[str, ...]  # ('N', 'P', 'A')

    def rank(self, value: str) -> int:
        return self.values.index(value)


@dataclass(frozen=True)
class DecisionTable:
    """
    A complete SSVC decision table: one outcome per combination of input values.
    """
    id: str
    name: str
    inputs: tuple[DecisionPoint, ...]
    outcome: DecisionPoint
    rows: dict[tuple[str, ...], str]

    def evaluate(self, values: dict[str, str]) -> str:
        return self.rows[tuple(values[dp.id] for dp in self.inputs)]


class Kind(Enum):
    DIRECT = 'direct'  # as the source states it: KEV, Vulnrichment, admin input
    DERIVED = 'derived'  # computed by a rule: CVSS vector, EPSS threshold, service
    # profile
    DEFAULT = 'default'  # no source answered


@dataclass(frozen=True)
class FindingContext:
    vul: VulnerabilityScanResult
    host: MyHost
    cve: str | None  # one context per CVE of the finding, None if it has none
    as_of: datetime  # scan end, or the historic scan time in a replay


@dataclass(frozen=True)
class Evidence:
    source: str
    decision_point: str
    value: str  # a key of the decision point, e.g. 'A', never 'active'
    kind: Kind
    detail: dict = field(default_factory=dict)  # what you need to audit it
