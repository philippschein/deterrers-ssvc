from dataclasses import dataclass


@dataclass(frozen=True)
class DecisionPoint:
    """
    One SSVC decision point with its values ordered from low to high.
    """
    id: str                   # 'ssvc:E:1.1.0'
    name: str                 # 'Exploitation'
    values: tuple[str, ...]   # ('N', 'P', 'A')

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