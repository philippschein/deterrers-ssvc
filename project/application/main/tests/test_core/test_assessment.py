from types import SimpleNamespace

from django.test import SimpleTestCase

from main.core.assessment import prefilter


def vul(name, qod=80, *threats):
    return SimpleNamespace(name=name, qod=qod,
                           overrides=[{'new_threat': t} for t in threats])


def names(vuls):
    return [v.name for v in vuls]


class PrefilterTest(SimpleTestCase):
    def test_qod_threshold_is_inclusive(self):
        self.assertEqual(names(prefilter([vul('a', 69), vul('b', 70)])), ['b'])

    def test_drops_false_positive_override(self):
        self.assertEqual(names(prefilter([vul('a', 80, 'False Positive')])), [])

    def test_keeps_other_overrides(self):
        self.assertEqual(names(prefilter([vul('a', 80, 'Low')])), ['a'])

    def test_keeps_order(self):
        vuls = [vul('c'), vul('a', 30), vul('b'), vul('d')]
        self.assertEqual(names(prefilter(vuls)), ['c', 'b', 'd'])
