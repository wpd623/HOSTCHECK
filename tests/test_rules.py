import unittest

from hostcheck import engine, rules


class RuleCatalogTests(unittest.TestCase):
    def test_ids_unique_and_indexed(self):
        ids = [r["id"] for r in rules.ALL]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), set(rules.BY_ID))

    def test_rule_metadata_is_valid(self):
        cats = {c["id"] for c in rules.CATEGORIES}
        for r in rules.ALL:
            with self.subTest(rule=r["id"]):
                self.assertIn(r["cat"], cats)
                self.assertIn(r["sev"], rules.SEV_LABEL)
                self.assertTrue(r["name"] and r["desc"] and r["source"])

    def test_category_helpers_fall_back_to_input(self):
        for c in rules.CATEGORIES:
            self.assertEqual(rules.cat_name(c["id"]), c["name"])
            self.assertEqual(rules.cat_code(c["id"]), c["code"])
        self.assertEqual(rules.cat_name("unknown"), "unknown")
        self.assertEqual(rules.cat_code("unknown"), "unknown")


class RuleEngineTests(unittest.TestCase):
    def test_evaluate_reports_all_rules_on_empty_snapshot(self):
        findings, hits = engine.evaluate({})
        self.assertEqual(findings, [])
        self.assertEqual([h["rule"] for h in hits], [r["id"] for r in rules.ALL])

    def test_hosts_redirect_triggers_r09(self):
        entries = engine.parse_hosts("127.0.0.1 localhost\n0.0.0.0 ads.example\n10.0.0.5 bank.example\n")
        findings, hits = engine.evaluate({"hosts": {"entries": entries}})
        r09 = next(h for h in hits if h["rule"] == "R-09")
        self.assertEqual(r09["status"], "hit")
        self.assertEqual(r09["hitCount"], 1)
        self.assertEqual([f["rule"] for f in findings], ["R-09"])
        self.assertEqual(findings[0]["severity"], "medium")

    def test_script_host_command_triggers_r02(self):
        snap = {"runItems": [{"hive": "HKCU", "key": "Run", "name": "Updater",
                              "command": "powershell -EncodedCommand AAAA"}]}
        findings, _ = engine.evaluate(snap)
        self.assertIn("R-02", [f["rule"] for f in findings])
