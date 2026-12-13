import re

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')


def cves_of(vul) -> list[str]:
    """
    The CVE IDs among a scan result's references, sorted and without duplicates.
    """
    return sorted({ref for ref in vul.refs if CVE_RE.match(ref)})


def parse_cvss(vector: str) -> dict[str, str]:
    """
    'CVSS:3.1/AV:N/AC:L/PR:N/...' -> {'AV': 'N', 'AC': 'L', 'PR': 'N', ...}
    """
    return dict(part.split(':', 1) for part in vector.split('/')
                if ':' in part and not part.startswith('CVSS:'))
