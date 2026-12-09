import json
import string
import unittest
from pathlib import Path

from triadbom import i18n

I18N_DIR = Path(i18n.__file__).resolve().parent


def _placeholders(text: str) -> set[str]:
    return {field for _, field, _, _ in string.Formatter().parse(text) if field}


class CatalogueParity(unittest.TestCase):
    def test_both_languages_present(self):
        self.assertTrue({"en", "ms"} <= set(i18n.available()))

    def test_keys_and_placeholders_match_default(self):
        base = i18n.catalogue(i18n.DEFAULT_LANG)
        for lang in i18n.available():
            with self.subTest(lang=lang):
                other = i18n.catalogue(lang)
                self.assertEqual(set(base), set(other))
                for key, text in base.items():
                    self.assertEqual(_placeholders(text), _placeholders(other[key]), key)
                    self.assertTrue(other[key].strip(), key)

    def test_catalogues_are_valid_json_objects(self):
        for path in I18N_DIR.glob("*.json"):
            with self.subTest(path=path.name):
                data = json.loads(path.read_text(encoding="utf-8"))
                self.assertIsInstance(data, dict)
                self.assertTrue(all(isinstance(v, str) for v in data.values()))


class MessagesLookup(unittest.TestCase):
    def test_format_and_fallback(self):
        en = i18n.Messages("en")
        self.assertIn("demo", en("cli.not_ready", command="demo"))
        with self.assertRaises(KeyError):
            en("no.such.key")

    def test_unknown_language_rejected(self):
        with self.assertRaises(ValueError):
            i18n.Messages("xx")


if __name__ == "__main__":
    unittest.main()
