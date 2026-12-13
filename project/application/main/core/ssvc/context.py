import re

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')


def cves_of(vul) -> list[str]:
    """
    The CVE IDs among a scan result's references, sorted and without duplicates.
    """
    return sorted({ref for ref in vul.refs if CVE_RE.match(ref)})
