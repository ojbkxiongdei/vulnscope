import base64
import gzip
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import sync


def record():
    return {
        "cveMetadata": {
            "cveId": "CVE-2025-0123", "state": "PUBLISHED", "datePublished": "2025-03-01T04:00:00Z",
            "assignerShortName": "Example"
        },
        "containers": {"cna": {
            "descriptions": [{"lang": "en", "value": "Original.\nSpecial <b>text</b>."}],
            "affected": [{"vendor": "Example", "product": "Test", "versions": [
                {"version": "0", "lessThan": "1.5", "status": "affected"},
                {"version": "1.8", "status": "unaffected"}
            ]}],
            "references": [{"url": "javascript:alert(1)"}, {"url": "https://example.org/1", "tags": ["vendor-advisory"]}],
        }}
    }


def read_package(path):
    return json.loads(gzip.decompress(base64.b64decode(path.read_text().split('"')[3])))


class SyncTests(unittest.TestCase):
    def test_preserve_source_and_version_bounds(self):
        raw = record()
        row = sync.normalize(raw)
        self.assertEqual(row["description"], raw["containers"]["cna"]["descriptions"][0]["value"])
        self.assertEqual(row["targets"], [["Example", "Test", ["< 1.5"]]])
        self.assertEqual(row["refs"], {"https://example.org/1": "vendor-advisory"})
        self.assertIsNone(row["rating"])
        self.assertEqual(sync.index_row(row)[6], 4)
        self.assertEqual(row["solutions"], [])

    def test_score_patch_and_solution(self):
        raw = record()
        cna = raw["containers"]["cna"]
        cna["metrics"] = [{"cvssV3_1": {"version": "3.1", "baseScore": 8.0}},
                          {"cvssV4_0": {"version": "4.0", "baseScore": 8.7}}]
        cna["solutions"] = [{"value": "Install release 2."}]
        row = sync.normalize(raw)
        self.assertEqual(sync.index_row(row)[5:7], [8.7, 2])
        self.assertEqual(row["solutions"], ["Install release 2."])
        row["refs"]["https://example.org/patch"] = "nvd-patch"
        self.assertEqual(sync.index_row(row)[6], 1)

    def test_rejection(self):
        self.assertIsNone(sync.normalize({"cveMetadata": {"state": "REJECTED"}}))

    def test_only_quote_positive_repair_statements(self):
        sentence = "Users are recommended to upgrade to version 3.21.0 or later."
        self.assertEqual(sync.fix_excerpt("Issue description.\n" + sentence), sentence)
        self.assertEqual(sync.fix_excerpt("This issue is not fixed in 3.0."), "")
        self.assertEqual(sync.fix_excerpt("Versions before 3.0 are affected."), "")

    def test_feed_update_and_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "complete").write_text("2")
            raw = record()
            old_id = "CVE-2025-0124"
            deleted = "CVE-2025-0125"
            current = sync.normalize(raw)
            data = {current["id"]: current, old_id: dict(current, id=old_id, published=1),
                    deleted: dict(current, id=deleted)}
            key = sync.bucket(current["id"])
            (directory / (key + ".gz")).write_bytes(sync.compress(data))
            now = sync.dt.datetime(2025, 3, 10, tzinfo=sync.UTC)
            sync.build(directory, directory, {key: {deleted: None}},
                       {old_id: ["2025-03-02", "Apply update."]},
                       {old_id: ([9.3, "3.1", "NVD"], ["https://example.org/patch"])}, {}, now)
            detail = read_package(directory / (key + ".js"))
            self.assertNotIn(deleted, detail)
            info, rows = read_package(directory / "latest.js")
            self.assertEqual(info["total"], 2)
            self.assertEqual(len(rows), 1)
            self.assertEqual(read_package(directory / "archive-0.js")[0][5:8], [9.3, 1, 1])

    def test_failure_retains_previous_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            previous = root / "data" / "latest.js"
            previous.parent.mkdir()
            previous.write_text("last known good")
            metadata = {"assets": [{"name": "2025-03-01_all_CVEs_at_midnight.zip.zip"}], "tag_name": "sample"}
            with patch.object(sync, "SITE", root), patch.object(sync, "CACHE", root / "cache"), \
                    patch.object(sync, "download", return_value=sync.encode(metadata)), \
                    patch.object(sync, "get_baseline", return_value=root), \
                    patch.object(sync, "changes", return_value=({}, "")), \
                    patch.object(sync, "data_sources", return_value=({}, {}, "")), \
                    patch.object(sync, "build", side_effect=ValueError("incomplete")):
                with self.assertRaises(ValueError):
                    sync.sync()
            self.assertEqual(previous.read_text(), "last known good")


if __name__ == "__main__":
    unittest.main()
