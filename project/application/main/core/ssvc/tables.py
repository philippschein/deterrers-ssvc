import json
import math
from pathlib import Path

from main.core.ssvc.model import DecisionPoint, DecisionTable

TABLE_DIR = Path(__file__).resolve().parent / 'tables'


def load_table(path: str | Path) -> DecisionTable:
    """
    Load a CERT/CC decision table and check that it is complete and consistent.
    """
    path = TABLE_DIR / path
    raw = json.loads(path.read_text())
    dps = {
        dp_id: DecisionPoint(dp_id, d['name'], tuple(v['key'] for v in d['values']))
        for dp_id, d in raw['decision_points'].items()
    }
    outcome = dps[raw['outcome']]
    # input order = key order of the mapping rows, so extra entries in decision_points don't matter
    inputs = tuple(dps[k] for k in raw['mapping'][0] if k != outcome.id)
    rows = {}
    for row in raw['mapping']:
        for dp in inputs + (outcome,):
            if row[dp.id] not in dp.values:
                raise ValueError(f"{path.name}: {row[dp.id]!r} is not a value of {dp.id}")
        key = tuple(row[dp.id] for dp in inputs)
        if key in rows:
            raise ValueError(f"{path.name}: duplicate row {key}")
        rows[key] = row[outcome.id]
    if len(rows) != math.prod(len(dp.values) for dp in inputs):
        raise ValueError(f"{path.name}: only {len(rows)} rows, table is incomplete")
    return DecisionTable(
        id=f"{raw['namespace']}:{raw['key']}:{raw['version']}",
        name=raw['name'],
        inputs=inputs,
        outcome=outcome,
        rows=rows,
    )
