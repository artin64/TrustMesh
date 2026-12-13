import copy
import unittest
from datetime import datetime, timezone

from app.core.canonical import canonical_json, strict_json_loads
from app.core.chain import GENESIS_HASH, format_timestamp, verify_chain
from tests.core.helpers import make_chain, rehash


class CanonicalJson(unittest.TestCase):
    def test_key_order_does_not_matter(self):
        self.assertEqual(canonical_json({"b": 1, "a": [1, 2]}), canonical_json({"a": [1, 2], "b": 1}))
        self.assertEqual(canonical_json({"a": 1, "b": "é"}), '{"a":1,"b":"é"}'.encode())

    def test_rfc8785_number_vectors(self):
        vectors = (
            (0.0, b"0"),
            (-0.0, b"0"),
            (1e-6, b"0.000001"),
            (1e-7, b"1e-7"),
            (1e30, b"1e+30"),
            (333333333.33333329, b"333333333.3333333"),
        )
        for value, expected in vectors:
            with self.subTest(value=value):
                self.assertEqual(canonical_json(value), expected)

    def test_rfc8785_utf16_key_order_and_escaping(self):
        self.assertEqual(canonical_json({"\ue000": 1, "😀": 2}), '{"😀":2,"\ue000":1}'.encode())
        self.assertEqual(canonical_json({"line\nfeed": "\u000f"}), b'{"line\\nfeed":"\\u000f"}')

    def test_foreign_types_and_invalid_numbers_rejected(self):
        for bad in ({"x": {1, 2}}, {1: "a"}, {"x": object()}, float("inf"), 2**53):
            with self.assertRaises(ValueError):
                canonical_json(bad)

    def test_strict_parser_rejects_duplicate_keys_and_non_interoperable_numbers(self):
        for bad in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":1e400}', '{"x":9007199254740992}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                strict_json_loads(bad)
        self.assertEqual(strict_json_loads('{"n":1.5}'), {"n": 1.5})


class HashChain(unittest.TestCase):
    def test_valid_chain(self):
        r = verify_chain(make_chain(6))
        self.assertTrue(r.ok)
        self.assertEqual((r.checked, r.head_seq), (6, 6))

    def test_empty_chain_is_ok(self):
        r = verify_chain([])
        self.assertTrue(r.ok)
        self.assertEqual(r.checked, 0)

    def test_modified_payload_detected(self):
        evs = make_chain(5)
        evs[2].payload = {**evs[2].payload, "sha256": "00" * 32}
        r = verify_chain(evs)
        self.assertFalse(r.ok)
        self.assertEqual((r.error_code, r.error_seq), ("event_hash_mismatch", 3))

    def test_modified_timestamp_detected(self):
        evs = make_chain(3)
        evs[1].created_at = evs[1].created_at.replace(microsecond=1)
        self.assertEqual(verify_chain(evs).error_code, "event_hash_mismatch")

    def test_deleted_middle_event_detected(self):
        evs = make_chain(5)
        del evs[2]
        r = verify_chain(evs)
        self.assertEqual((r.error_code, r.error_seq), ("seq_gap", 4))

    def test_deleted_first_event_detected(self):
        evs = make_chain(4)[1:]
        self.assertEqual(verify_chain(evs).error_code, "seq_gap")

    def test_swapped_sequence_detected(self):
        evs = make_chain(4)
        evs[1].seq, evs[2].seq = evs[2].seq, evs[1].seq
        self.assertFalse(verify_chain(evs).ok)

    def test_duplicate_sequence_detected(self):
        evs = make_chain(3)
        dup = copy.copy(evs[1])
        self.assertEqual(verify_chain(evs + [dup]).error_code, "seq_duplicate")

    def test_inserted_event_detected(self):
        evs = make_chain(4)
        forged = copy.copy(evs[1])
        forged.seq = 3
        forged.payload = {"forged": True}
        self.assertFalse(verify_chain([evs[0], evs[1], forged, evs[3]]).ok)

    def test_tail_truncation_needs_an_anchor(self):
        evs = make_chain(5)
        anchor = (5, evs[4].event_hash)          # anchored in the external registry
        truncated = evs[:3]
        self.assertTrue(verify_chain(truncated).ok, "chain alone cannot see tail truncation")
        r = verify_chain(truncated, anchors=[anchor])
        self.assertEqual(r.error_code, "chain_shorter_than_anchor")

    def test_full_recompute_is_caught_only_by_anchor(self):
        evs = make_chain(5)
        anchor = (4, evs[3].event_hash)
        evs[1].payload = {"sha256": "ff" * 32}
        rehash(evs)                               # attacker recomputes every hash
        self.assertTrue(verify_chain(evs).ok)
        self.assertEqual(verify_chain(evs, anchors=[anchor]).error_code, "anchor_mismatch")

    def test_valid_anchor_passes(self):
        evs = make_chain(5)
        self.assertTrue(verify_chain(evs, anchors=[(5, evs[4].event_hash), (2, evs[1].event_hash)]).ok)

    def test_timestamp_format_and_naive_rejected(self):
        self.assertEqual(format_timestamp(datetime(2026, 1, 2, 3, 4, 5, 6, tzinfo=timezone.utc)), "2026-01-02T03:04:05.000006Z")
        with self.assertRaises(ValueError):
            format_timestamp(datetime(2026, 1, 2))

    def test_genesis_constant(self):
        self.assertEqual(make_chain(1)[0].prev_hash, GENESIS_HASH)


if __name__ == "__main__":
    unittest.main()
