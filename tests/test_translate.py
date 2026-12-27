import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import translate as zh
from scripts import verify


class TranslationTests(unittest.TestCase):
    def setUp(self):
        zh.sentence.cache_clear()
        self.addCleanup(zh.sentence.cache_clear)
        self.row = {
            "id": "CVE-2025-0123",
            "description": "First line.\nInstall the patch.",
            "solutions": ["Update to 1.2.3.", "Install the patch."],
            "workarounds": ["Disable the feature."],
            "excerpt": "Install the patch.",
            "kev": ["2025-01-15", "Install the patch."],
            "refs": {"https://example.org/advisory": "vendor-advisory"},
        }

    def test_translation_round_trip_and_changed_text(self):
        with tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()), patch.multiple(
                    zh, DATA=Path(root), WORK=Path(root) / "work", MEMORY=Path(root) / "memory.gz"):
            record = zh.DATA / "2025-0.js"
            index = zh.DATA / "latest.js"
            zh.bundle(record, record.stem, {self.row["id"]: self.row})
            zh.bundle(index, index.stem, [{"total": 1}, []])
            zh.prepare(16)
            parts, pending = zh.load_cache(zh.WORK / "tasks.gz")
            self.assertEqual(parts, 1)
            self.assertCountEqual(pending, set(zh.strings(self.row)))
            with self.assertRaises(KeyError):
                zh.finish()
            result = {zh.digest(t): "译文" + t for t in pending}
            zh.save_cache(zh.WORK / "result-0.gz", result)
            zh.finish()
            row = zh.read(record)[self.row["id"]]
            verify.verify_zh(row)
            localized = row.pop("zh")
            self.assertEqual(row, self.row)
            self.assertEqual(localized["excerpt"], localized["solutions"][1])
            self.assertEqual(localized["kev"], "译文Install the patch.")
            self.assertEqual(zh.read(index)[0]["translation"]["count"], 1)

            zh.prepare(16)
            with patch.object(zh, "setup_model") as setup:
                zh.work(0, 1)
                setup.assert_not_called()
            zh.finish()
            cached = zh.load_cache(zh.MEMORY)
            cached[zh.digest("Update to 1.2.3.")] = "升级至 1.2.8。"
            zh.save_cache(zh.MEMORY, cached)
            zh.prepare(16)
            self.assertEqual(zh.load_cache(zh.WORK / "tasks.gz"), [1, ["Update to 1.2.3."]])

            row["solutions"][0] = "Update to 1.2.4."
            zh.bundle(record, record.stem, {row["id"]: row})
            zh.prepare(16)
            self.assertEqual(zh.load_cache(zh.WORK / "tasks.gz"), [1, ["Update to 1.2.4."]])
            self.assertFalse((zh.WORK / "result-0.gz").exists())

    def test_reject_incomplete_or_blank_translation(self):
        row = self.row
        row["zh"] = zh.mapped(row, {zh.digest(s): "示例" for s in zh.strings(row)})
        for key, value in (("solutions", ["示例"]), ("description", ""), ("kev", "  "),
                           ("workarounds", [""]), ("excerpt", None)):
            with self.subTest(field=key), patch.dict(row["zh"], {key: value}):
                with self.assertRaisesRegex(ValueError, key):
                    verify.verify_zh(row)

    def test_terminology_uses_source_context(self):
        self.assertEqual(zh.terminology("In Example before 2.0, text.", "在Example之前的2.0中，内容。"),
                         "在 Example 早于 2.0 的版本中，内容。")
        self.assertEqual(zh.terminology("A use-after-free issue.", "免费问题后的使用。"), "释放后使用问题。")
        self.assertEqual(zh.terminology("Free usage.", "免费使用。"), "免费使用。")
        self.assertEqual(zh.terminology("Input sanitization and output escaping",
                                        "输入消毒和输出脱水"), "输入过滤和输出转义")

    def test_codes_urls_and_upgrade_ranges(self):
        self.assertTrue(zh.same_versions("2.0 before 2.0.1", "2.0.1 之前的 2.0"))
        self.assertFalse(zh.same_versions("2.0 before 2.0.1", "2.0.1 之前的 2.1"))
        self.assertEqual(zh.translate("CVE-2008-6127.2a"), "CVE-2008-6127.2a")
        self.assertEqual(zh.translate("$ echo 1.2.3"), "$ echo 1.2.3")
        version = "1.3.1.230e50f7b89663316c70de7b0e3db6f6b9340489"
        with patch.object(zh, "ENGINE", Mock()) as model:
            model.translate.return_value = "版本"
            self.assertIn(version, zh.translate("Release " + version))
        self.assertEqual(zh.translate("Upgrade to version 1.2.3 or later."), "请升级至 1.2.3 或更高版本。")
        literal = "CVE-2025-0123 https://example.org/1.2.3 " + chr(96) + "app --check" + chr(96)
        self.assertEqual(zh.translate(literal), literal)
        engine = Mock()
        engine.translate.side_effect = lambda text: "已修复于 9.8.7" if "1.2.3" in text else "已修复于"
        with patch.object(zh, "ENGINE", engine):
            output = zh.translate("Fixed in 1.2.3")
        self.assertEqual(output, "已修复于 1.2.3")
