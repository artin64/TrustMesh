from scripts.verify_handover_bundle import _file_for


def test_untrusted_manifest_id_cannot_be_used_as_a_path_or_glob(tmp_path):
    evidence_dir = tmp_path / "received"
    evidence_dir.mkdir()
    (evidence_dir / "only--file.bin").write_bytes(b"in the evidence directory")
    (tmp_path / "outside--file.bin").write_bytes(b"outside the evidence directory")

    assert _file_for(evidence_dir, "*") is None
    assert _file_for(evidence_dir, "../outside") is None
    assert _file_for(evidence_dir, "..\\outside") is None
