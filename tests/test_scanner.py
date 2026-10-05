import os
import struct

import pytest

from app import signatures as S
from app.scanner import ScanConfig, Scanner, detect_format, detect_safetensors, redact
from tests.fixtures import gguf_bytes, safetensors_bytes


def scan(root):
    sc = Scanner(ScanConfig(root=root, include_processes=False, include_network=False))
    return {f.path: f for f in sc.run()}, sc


# ---------------------------------------------------------------- detection
def test_detects_all_planted_artifacts(host):
    root, expect = host
    found, _ = scan(root)
    for label, path in expect.items():
        assert path in found, f"missed {label}: {path}"


def test_disguised_models_are_critical(host):
    root, expect = host
    found, _ = scan(root)
    for k in ("masquerade_ghost", "tmp_ghost", "masquerade_pdf"):
        f = found[expect[k]]
        assert f.severity == "critical", (k, f.severity)
        assert any("masquerading" in e for e in f.evidence)


def test_ghost_copies_are_sha256_verified(host):
    root, expect = host
    found, _ = scan(root)
    ghost = found[expect["tmp_ghost"]]
    assert ghost.category == "ghost_copy"
    assert len(ghost.sha256) == 64
    primary = found[expect["ollama_blob"]]
    assert primary.category == "model_weights"  # legit store copy is the primary, not a ghost
    assert ghost.sha256 == primary.sha256


def test_content_addressed_blobs_not_flagged_as_masquerade(host):
    root, expect = host
    found, _ = scan(root)
    assert found[expect["ollama_blob"]].category != "masquerade"
    assert found[expect["hf_safetensors"]].category != "masquerade"


def test_decoys_not_high_severity(host):
    root, _ = host
    found, _ = scan(root)
    home = os.path.join(root, "home/zack")
    for decoy in ("Documents/firmware.bin", "Pictures/real.jpg", "projects/web/config.json"):
        assert os.path.join(home, decoy) not in found, decoy
    assert os.path.join(root, "etc/systemd/system/nginx.service") not in found
    fake = found[os.path.join(home, "projects/fake.gguf")]
    assert fake.severity == "low" and fake.confidence < 50


def test_secrets_redacted(host):
    root, expect = host
    found, _ = scan(root)
    f = found[expect["env_secrets"]]
    blob = " ".join(f.evidence)
    assert "Anthropic" in blob and "OpenAI" in blob and "Hugging Face" in blob
    assert "Z" * 20 not in blob and "Q" * 20 not in blob, "secret leaked into evidence"


def test_persistence(host):
    root, expect = host
    found, _ = scan(root)
    assert found[expect["systemd"]].category == "persistence"
    assert found[expect["cron"]].category == "persistence"


def test_known_dir_sizes_aggregate(host):
    root, _ = host
    found, _ = scan(root)
    ollama = found[os.path.join(root, "home/zack/.ollama")]
    assert ollama.kind == "dir" and ollama.size >= 3 * 1024 * 1024


def test_header_helpers(tmp_path):
    g = tmp_path / "x.bin"
    g.write_bytes(gguf_bytes(4096))
    assert detect_format(str(g), 4096, ".bin")[0] == "gguf"
    st = tmp_path / "y"
    data = safetensors_bytes(8192)
    st.write_bytes(data)
    assert detect_safetensors(str(st), len(data), data[:4096])
    bogus = tmp_path / "z"
    bogus.write_bytes(struct.pack("<Q", 10**12) + b"{}")
    assert not detect_safetensors(str(bogus), 10, bogus.read_bytes())


def test_redact():
    assert redact(b"sk-ant-api03-" + b"A" * 90) .startswith("sk-ant-")
    assert "AAAAAAAAAA" not in redact(b"sk-ant-api03-" + b"A" * 90)


def test_exclusions(host):
    root, expect = host
    sc = Scanner(ScanConfig(root=root, include_processes=False, include_network=False,
                            exclude_paths=(os.path.join(root, "tmp"),)))
    paths = {f.path for f in sc.run()}
    assert expect["tmp_ghost"] not in paths


def test_cancel(host):
    root, _ = host
    sc = Scanner(ScanConfig(root=root, include_processes=False, include_network=False))
    sc.p.cancelled = True
    sc.run()
    assert sc.p.phase == "cancelled"
