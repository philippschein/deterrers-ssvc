from main.core.risk_assessor import VulnerabilityScanResult


def prefilter(vuls: list[VulnerabilityScanResult],
              qod_threshold: int = 70) -> list[VulnerabilityScanResult]:
    """
    Keep findings with a QoD of at least qod_threshold and no False Positive override.

    Both assessors get the filtered list, so they judge the same findings.
    """
    return [v for v in vuls
            if v.qod >= qod_threshold
            and not any(o['new_threat'] == 'False Positive' for o in v.overrides)]
