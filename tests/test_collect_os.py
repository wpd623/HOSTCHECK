import os
import unittest
from unittest import mock

from hostcheck import collect, report


NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"


class CollectOsTests(unittest.TestCase):
    def _collect(self, values, ubr=(1234, True)):
        def fake_get_string(root, path, name, wow=collect.WOW64):
            self.assertEqual(root, collect.HKLM)
            self.assertEqual(path, NT)
            self.assertEqual(wow, collect.WOW64)
            return values.get(name, ("", False))

        with mock.patch.object(collect, "reg_get_string", side_effect=fake_get_string) as get_string, \
                mock.patch.object(collect, "reg_get_dword", return_value=ubr) as get_dword, \
                mock.patch.object(collect.platform, "machine", return_value="AMD64"), \
                mock.patch.object(collect.socket, "gethostname", return_value="TEST-HOST"), \
                mock.patch.object(collect, "is_admin", return_value=True), \
                mock.patch.dict(os.environ, {"USERNAME": "Tester"}):
            result = collect.Collector().collect_os()
        return result, get_string, get_dword

    def test_reads_edition_id_from_current_version_key(self):
        result, get_string, _ = self._collect({
            "ProductName": ("Windows 10 Pro", True),
            "DisplayVersion": ("22H2", True),
            "EditionID": ("Professional", True),
            "CurrentBuildNumber": ("19045", True),
        })

        self.assertEqual(result["EditionID"], "Professional")
        self.assertEqual(result["productName"], "Windows 10 Pro")
        self.assertEqual(result["displayVersion"], "22H2")
        self.assertEqual(result["build"], "19045")
        self.assertEqual(result["ubr"], "1234")
        get_string.assert_any_call(collect.HKLM, NT, "EditionID", collect.WOW64)

    def test_edition_id_falls_back_to_empty_string_when_unreadable(self):
        result, _, get_dword = self._collect({
            "ProductName": ("Windows 10 Pro", True),
            "DisplayVersion": ("22H2", True),
            "CurrentBuildNumber": ("19045", True),
        }, ubr=(0, False))

        self.assertIn("EditionID", result)
        self.assertEqual(result["EditionID"], "")
        self.assertEqual(result["productName"], "Windows 10 Pro")
        self.assertEqual(result["build"], "19045")
        self.assertEqual(result["ubr"], "")
        get_dword.assert_called_once_with(collect.HKLM, NT, "UBR", collect.WOW64)


class HostReportEditionTests(unittest.TestCase):
    def _host(self, os_snapshot):
        snap = {"os": os_snapshot, "collectedAt": "2027-01-01T00:00:00"}
        rep = report.build_report(snap, [], [], "1.0.0")
        return rep["host"]

    def test_report_host_includes_edition_id(self):
        host = self._host({"productName": "Windows 11 Home", "EditionID": "Core"})

        self.assertEqual(host["EditionID"], "Core")
        self.assertEqual(host["productName"], "Windows 11 Home")

    def test_report_host_uses_empty_edition_id_for_older_snapshots(self):
        host = self._host({"productName": "Windows 11 Pro"})

        self.assertEqual(host["EditionID"], "")
        self.assertEqual(host["productName"], "Windows 11 Pro")


if __name__ == "__main__":
    unittest.main()
