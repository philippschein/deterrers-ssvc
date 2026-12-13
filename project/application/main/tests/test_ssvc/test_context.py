from types import SimpleNamespace

from django.test import SimpleTestCase

from main.core.ssvc.context import cves_of, parse_cvss


def vul(*refs):
    return SimpleNamespace(refs=list(refs))


class CvesOfTest(SimpleTestCase):
    def test_keeps_only_cve_ids(self):
        v = vul('CVE-2021-44228', 'https://logging.apache.org/log4j/2.x/security.html',
                'WID-SEC-2021-2303', 'DFN-CERT-2021-2551', 'CVE-2021-45046')
        self.assertEqual(cves_of(v), ['CVE-2021-44228', 'CVE-2021-45046'])

    def test_ignores_cve_inside_url(self):
        self.assertEqual(cves_of(vul('https://nvd.nist.gov/vuln/detail/CVE-2021-44228')), [])

    def test_removes_duplicates_and_sorts(self):
        self.assertEqual(cves_of(vul('CVE-2024-0002', 'CVE-2023-12345', 'CVE-2024-0002')),
                         ['CVE-2023-12345', 'CVE-2024-0002'])

    def test_finding_without_cve(self):
        self.assertEqual(cves_of(vul()), [])


class ParseCvssTest(SimpleTestCase):
    def test_v2(self):
        self.assertEqual(parse_cvss('AV:N/AC:L/Au:N/C:P/I:P/A:P'),
                         {'AV': 'N', 'AC': 'L', 'Au': 'N', 'C': 'P', 'I': 'P', 'A': 'P'})

    def test_v3_1(self):
        self.assertEqual(parse_cvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
                         {'AV': 'N', 'AC': 'L', 'PR': 'N', 'UI': 'N', 'S': 'U',
                          'C': 'H', 'I': 'H', 'A': 'H'})

    def test_v4_with_exploit_maturity(self):
        self.assertEqual(
            parse_cvss('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A'),
            {'AV': 'N', 'AC': 'L', 'AT': 'N', 'PR': 'N', 'UI': 'N', 'VC': 'H', 'VI': 'H',
             'VA': 'H', 'SC': 'N', 'SI': 'N', 'SA': 'N', 'E': 'A'})

    def test_empty_vector(self):
        self.assertEqual(parse_cvss(''), {})
