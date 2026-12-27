"""Tests for the frozen-plan table index (plan2:A0A-10), on a synthetic source."""
import hashlib
import json
import unittest

import gen_anchor_index as index

SOURCE = """# title

### 6.1.2 table

text before

| operation | plane |
|---|---|
| experiment.register；evaluation.start/status | a |
| job.status；job.cancel（note） | a |
| 控制面登记与审阅（other actions） | a |
| restore | b |

text after
""".encode()
SOURCE_SHA = hashlib.sha256(SOURCE).hexdigest()


class AnchorIndexTest(unittest.TestCase):
    def test_rows_carry_line_numbers_and_expanded_names(self):
        document = json.loads(index.render(SOURCE, SOURCE_SHA))
        self.assertEqual(document["v47_sha256"], SOURCE_SHA)
        self.assertEqual(
            document["rows"],
            [
                {"line": 9, "names": ["experiment.register", "evaluation.start", "evaluation.status"]},
                {"line": 10, "names": ["job.status", "job.cancel"]},
                {"line": 11, "names": ["control.review"]},
                {"line": 12, "names": ["restore"]},
            ],
        )

    def test_other_bytes_are_refused(self):
        with self.assertRaises(index.IndexFailure):
            index.render(SOURCE + b"x", SOURCE_SHA)
        with self.assertRaises(index.IndexFailure):
            index.render(SOURCE)

    def test_unparsable_cell_and_missing_section_are_refused(self):
        with self.assertRaises(index.IndexFailure):
            index.expand("Not A Name")
        with self.assertRaises(index.IndexFailure):
            index.table_rows("# nothing here\n")


if __name__ == "__main__":
    unittest.main()
