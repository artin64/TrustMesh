from __future__ import annotations

from pathlib import Path

import pytest

from scripts import suricata_eve_shipper as shipper


def test_endpoint_allows_https_and_loopback_http_only():
    assert shipper.endpoint_url("https://trustmesh.example") == "https://trustmesh.example/api/telemetry/ingest"
    assert shipper.endpoint_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000/api/telemetry/ingest"
    with pytest.raises(shipper.ShipperError):
        shipper.endpoint_url("http://trustmesh.example")
    with pytest.raises(shipper.ShipperError):
        shipper.endpoint_url("https://trustmesh.example/api")


def test_shipper_preserves_crlf_record_bytes_and_waits_for_complete_lines(tmp_path: Path, monkeypatch):
    eve = tmp_path / "eve.json"
    state = tmp_path / "state.json"
    first = b'{"event_type":"alert","timestamp":"2026-12-08T12:00:00Z"}\r'
    partial = b'{"event_type":"flow"'
    eve.write_bytes(first + b"\n" + partial)
    sent = []
    monkeypatch.setattr(shipper, "_post", lambda url, token, records, timeout: sent.append(records) or 200)

    assert shipper.drain_once(eve, state, "https://trustmesh.example/api", "token", 3) == 1
    assert sent == [[first]]
    assert state.exists()
    assert int(__import__("json").loads(state.read_text())["offset"]) == len(first) + 1

    with eve.open("ab") as handle:
        handle.write(b",\"timestamp\":\"2026-12-08T12:00:01Z\"}\n")
    assert shipper.drain_once(eve, state, "https://trustmesh.example/api", "token", 3) == 1
    assert len(sent) == 2


def test_shipper_checkpoint_advances_only_after_success(tmp_path: Path, monkeypatch):
    eve = tmp_path / "eve.json"
    state = tmp_path / "state.json"
    eve.write_bytes(b'{"event_type":"flow","timestamp":"2026-12-08T12:00:00Z"}\n')

    def fail(*args, **kwargs):
        raise shipper.ShipperError("network failure")

    monkeypatch.setattr(shipper, "_post", fail)
    with pytest.raises(shipper.ShipperError):
        shipper.drain_once(eve, state, "https://trustmesh.example/api", "token", 3)
    assert not state.exists()

    sent = []
    monkeypatch.setattr(shipper, "_post", lambda url, token, records, timeout: sent.append(records) or 200)
    assert shipper.drain_once(eve, state, "https://trustmesh.example/api", "token", 3) == 1
    assert shipper.drain_once(eve, state, "https://trustmesh.example/api", "token", 3) == 0
    assert len(sent) == 1


def test_shipper_refuses_checkpoint_for_replaced_file(tmp_path: Path):
    original = tmp_path / "eve.json"
    state = tmp_path / "state.json"
    original.write_bytes(b"{}\n")
    shipper._write_state(state, shipper._identity(original), 0)
    original.rename(tmp_path / "eve.rotated.json")
    original.write_bytes(b"{}\n")
    with pytest.raises(shipper.ShipperError, match="identity changed"):
        shipper.drain_once(original, state, "https://trustmesh.example/api", "token", 3)
