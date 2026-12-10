from django.test import SimpleTestCase

from main.core.ssvc.tables import load_table


class DeployerTableTest(SimpleTestCase):
    def setUp(self):
        self.table = load_table('ssvc/deployer_patch_application_priority_1_0_0.json')

    def outcome(self, e, exp, a, hi):
        return self.table.evaluate({'ssvc:E:1.1.0': e, 'ssvc:EXP:1.0.1': exp,
                                    'ssvc:A:2.0.0': a, 'ssvc:HI:2.0.2': hi})

    def test_shape(self):
        self.assertEqual(len(self.table.rows), 72)
        self.assertEqual(self.table.outcome.values, ('D', 'S', 'O', 'I'))
