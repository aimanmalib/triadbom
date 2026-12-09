import unittest
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parents[1] / "slides" / "template.pptx"

try:
    from pptx import Presentation
except ImportError:  # python-pptx is a development dependency only
    Presentation = None


@unittest.skipIf(Presentation is None, "python-pptx not installed")
class OfficialSlideTemplate(unittest.TestCase):
    def test_template_opens_with_five_content_layouts(self):
        deck = Presentation(str(TEMPLATE))
        layouts = [layout.name for master in deck.slide_masters for layout in master.slide_layouts]
        event_layouts = [name for name in layouts if name.startswith("SAFE-IoT")]
        self.assertGreaterEqual(len(event_layouts), 5, layouts)
        self.assertGreaterEqual(len(deck.slides), 1)


if __name__ == "__main__":
    unittest.main()
