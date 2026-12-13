import hashlib
from datetime import timezone

import pytest

from app.modules.telemetry.eve import InvalidEveRecord, normalize_eve_record, split_eve_body


def test_normalizer_hashes_exact_record_bytes_and_keeps_source_time_as_observation():
    raw = (b'{ "timestamp":"2026-12-08T12:34:56.123456+0000", "event_type":"alert",'
           b'"flow_id":18446744073709551615,"src_ip":"192.0.2.8","dest_ip":"2001:db8::1",'
           b'"src_port":443,"proto":"TCP","alert":{"signature":"Example rule",'
           b'"signature_id":7,"category":"Attempted Information Leak","severity":2}}')
    event = normalize_eve_record(raw)
    assert event.raw_record == raw
    assert event.source_digest == hashlib.sha256(raw).hexdigest()
    assert event.event_type == "alert"
    assert event.observed_at.tzinfo == timezone.utc
    assert event.flow_id == "18446744073709551615"
    assert event.src_ip == "192.0.2.8" and event.dest_ip == "2001:db8::1"
    assert event.signature_id == 7 and event.engine_severity == 2


def test_ndjson_delimiter_is_not_part_of_record_but_crlf_record_bytes_are_preserved():
    raw = b'{"timestamp":"2026-12-08T12:34:56Z","event_type":"flow"}'
    assert split_eve_body(raw + b"\n", "application/x-ndjson") == [raw]
    assert split_eve_body(raw + b"\r\n", "application/x-ndjson") == [raw + b"\r"]


@pytest.mark.parametrize("raw", [
    b"[]",
    b'{"timestamp":"2026-12-08T12:34:56","event_type":"alert"}',
    b'{"timestamp":"2026-12-08T12:34:56Z","event_type":"alert","src_ip":"999.0.0.1"}',
    b'{"timestamp":"2026-12-08T12:34:56Z","event_type":"alert","src_port":true}',
    b'{"timestamp":"2026-12-08T12:34:56Z","event_type":"alert","x":NaN}',
])
def test_rejects_malformed_untrusted_source_fields(raw):
    with pytest.raises(InvalidEveRecord):
        normalize_eve_record(raw)


def test_ndjson_batch_bounds_are_enforced():
    with pytest.raises(InvalidEveRecord):
        split_eve_body(b"\n".join([b"{}"] * 101), "application/x-ndjson")


def test_duplicate_keys_and_excessive_json_nesting_are_rejected():
    duplicate = b'{"timestamp":"2026-12-08T12:34:56Z","event_type":"flow","event_type":"alert"}'
    nested = (b'{"timestamp":"2026-12-08T12:34:56Z","event_type":"flow","x":' +
              b"[" * 2500 + b"0" + b"]" * 2500 + b"}")
    with pytest.raises(InvalidEveRecord):
        normalize_eve_record(duplicate)
    with pytest.raises(InvalidEveRecord):
        normalize_eve_record(nested)

