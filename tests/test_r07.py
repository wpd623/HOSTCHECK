import unittest

from hostcheck import engine, report, rules


HOME_EDITIONS = ("Core", "CoreSingleLanguage", "CoreCountrySpecific", "CoreN")
RDP_FIREWALL_RULE = "Remote Desktop - User Mode (TCP-In)|action=Allow|dir=In|protocol=6|LPort=3389"


def snapshot(edition="Professional", deny=0, has_value=True, firewall=None, with_edition=True):
    """构造只含 R-07 输入的最小快照，不读取真实注册表。"""
    os_info = {
        "productName": "Windows 10 Pro",
        "displayVersion": "22H2",
        "build": "19045",
        "ubr": "3803",
        "arch": "x64",
    }
    if with_edition:
        os_info["EditionID"] = edition
    return {
        "os": os_info,
        "rdp": {
            "hasValue": has_value,
            "denyConnections": deny,
            "firewallRules": list(firewall or []),
            "termServiceStart": "2",
        },
    }


def rule_hit(hits, rule_id="R-07"):
    return next(h for h in hits if h["rule"] == rule_id)


def rule_findings(findings, rule_id="R-07"):
    return [f for f in findings if f["rule"] == rule_id]


class R07HomeEditionTests(unittest.TestCase):
    def test_home_editions_do_not_produce_r07_finding_and_are_not_applicable(self):
        for edition in HOME_EDITIONS:
            with self.subTest(edition=edition):
                findings, hits = engine.evaluate(snapshot(
                    edition=edition,
                    deny=0,
                    firewall=[RDP_FIREWALL_RULE],
                ))

                self.assertEqual(rule_findings(findings), [])
                self.assertFalse(any(f["severity"] == "medium" for f in findings))
                hit = rule_hit(hits)
                self.assertEqual(hit["status"], "not-applicable")
                self.assertEqual(hit["hitCount"], 0)
                self.assertNotIn("findingId", hit)
                self.assertIn("不适用", hit["note"])
                self.assertIn(edition, hit["note"])

    def test_home_edition_with_unreadable_rdp_config_is_still_not_applicable(self):
        findings, hits = engine.evaluate(snapshot(edition="Core", has_value=False))

        self.assertEqual(rule_findings(findings), [])
        hit = rule_hit(hits)
        self.assertEqual(hit["status"], "not-applicable")
        self.assertNotEqual(hit["status"], "error")
        self.assertIn("EditionID=Core", hit["note"])

    def test_home_edition_detection_ignores_case_and_surrounding_whitespace(self):
        findings, hits = engine.evaluate(snapshot(edition="  coresinglelanguage  ", deny=0))

        self.assertEqual(rule_findings(findings), [])
        self.assertEqual(rule_hit(hits)["status"], "not-applicable")


class R07ApplicableEditionTests(unittest.TestCase):
    def test_professional_and_enterprise_keep_medium_finding_when_rdp_is_allowed(self):
        for edition in ("Professional", "Enterprise"):
            with self.subTest(edition=edition):
                findings, hits = engine.evaluate(snapshot(edition=edition, deny=0))

                r07 = rule_findings(findings)
                self.assertEqual(len(r07), 1)
                self.assertEqual(r07[0]["severity"], "medium")
                self.assertIn("远程桌面已启用", r07[0]["title"])
                hit = rule_hit(hits)
                self.assertEqual(hit["status"], "hit")
                self.assertEqual(hit["hitCount"], 1)
                self.assertEqual(hit["findingId"], r07[0]["id"])

    def test_professional_with_rdp_denied_is_clean(self):
        findings, hits = engine.evaluate(snapshot(edition="Professional", deny=1))

        self.assertEqual(rule_findings(findings), [])
        hit = rule_hit(hits)
        self.assertEqual(hit["status"], "clean")
        self.assertEqual(hit["hitCount"], 0)
        self.assertNotIn("findingId", hit)

    def test_empty_unknown_or_missing_edition_keeps_original_detection(self):
        cases = (
            ("empty", {"edition": ""}),
            ("unknown", {"edition": "UnknownEdition"}),
            ("missing", {"with_edition": False}),
        )
        for label, kwargs in cases:
            with self.subTest(edition=label):
                findings, hits = engine.evaluate(snapshot(deny=0, **kwargs))

                self.assertEqual(len(rule_findings(findings)), 1)
                self.assertEqual(rule_findings(findings)[0]["severity"], "medium")
                hit = rule_hit(hits)
                self.assertEqual(hit["status"], "hit")
                self.assertEqual(hit["hitCount"], 1)

    def test_unreadable_rdp_config_keeps_error_for_applicable_and_unknown_editions(self):
        for edition in ("Professional", "UnknownEdition"):
            with self.subTest(edition=edition):
                findings, hits = engine.evaluate(snapshot(edition=edition, has_value=False))

                self.assertEqual(rule_findings(findings), [])
                hit = rule_hit(hits)
                self.assertEqual(hit["status"], "error")
                self.assertIn("未能读取远程桌面配置", hit["note"])


class R07ReportTests(unittest.TestCase):
    def test_report_exposes_home_not_applicable_without_deducting_points(self):
        snap = snapshot(edition="Core", deny=0)
        findings, hits = engine.evaluate(snap)

        rep = report.build_report(snap, findings, hits, "1.0.0")

        hit = rule_hit(rep["ruleHits"])
        self.assertEqual(hit["status"], "not-applicable")
        self.assertIn("不适用", hit["note"])
        self.assertEqual(rule_findings(rep["findings"]), [])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["level"], "良好")
        self.assertEqual(rep["summary"]["notApplicableRules"], 1)
        self.assertEqual(rep["summary"]["skippedRules"], 0)
        self.assertEqual(rep["summary"]["checkedRules"], len(rules.ALL))

        text = report.format_text(rep)
        self.assertIn("不适用当前系统的规则（未检测、不计分）", text)
        self.assertIn("R-07", text)
        self.assertIn("EditionID=Core", text)

    def test_report_for_professional_keeps_r07_hit_and_deduction(self):
        snap = snapshot(edition="Professional", deny=0)
        findings, hits = engine.evaluate(snap)

        rep = report.build_report(snap, findings, hits, "1.0.0")

        hit = rule_hit(rep["ruleHits"])
        self.assertEqual(hit["status"], "hit")
        self.assertEqual(rep["summary"]["notApplicableRules"], 0)
        self.assertEqual(rep["score"], 97)


if __name__ == "__main__":
    unittest.main()
