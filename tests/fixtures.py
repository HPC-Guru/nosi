"""
Builds a synthetic "host filesystem" with planted AI artifacts (and decoys) so
the engine can be verified end-to-end without touching a real machine.

    python -m tests.fixtures /path/to/fake_host
"""
from __future__ import annotations

import json
import os
import struct
import sys
import zipfile
import zlib

MB = 1024 * 1024


def _w(path: str, data: bytes, mode: int | None = None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    if mode:
        os.chmod(path, mode)


def gguf_bytes(size: int = 3 * MB, seed: int = 1) -> bytes:
    hdr = b"GGUF" + struct.pack("<IQQ", 3, 291, 24)
    body = (b"general.architecture\x00llama\x00" + bytes([seed])) * 64
    return (hdr + body).ljust(size, bytes([seed]))


def safetensors_bytes(size: int = 2 * MB) -> bytes:
    header = json.dumps({"__metadata__": {"format": "pt"},
                         "model.embed.weight": {"dtype": "F16", "shape": [512, 1024], "data_offsets": [0, size - 512]}}).encode()
    header = header.ljust(((len(header) + 7) // 8) * 8, b" ")
    return (struct.pack("<Q", len(header)) + header).ljust(size, b"\x01")


def pytorch_zip(path: str, size: int = 2 * MB):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        z.writestr("archive/data.pkl", b"\x80\x02}q\x00.")
        z.writestr("archive/byteorder", b"little")
        z.writestr("archive/data/0", os.urandom(size))
        z.writestr("archive/version", b"3\n")


def png_with_text(key: bytes, val: bytes) -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tEXt", key + b"\x00" + val) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def build(root: str) -> dict:
    """Returns the expected detections keyed by label -> display path."""
    H = os.path.join(root, "home", "zack")
    expect = {}
    model = gguf_bytes()

    # --- legitimate-location models
    p = os.path.join(H, ".ollama/models/blobs/sha256-6a0746a1ec1aef3e7ec53868f220ff6e389f6f8ef87a01d77c96807de94ca2aa")
    _w(p, model); expect["ollama_blob"] = p
    _w(os.path.join(H, ".ollama/id_ed25519"), b"-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n")
    hf = os.path.join(H, ".cache/huggingface/hub/models--acme--tiny/blobs")
    _w(os.path.join(hf, "a1b2c3"), safetensors_bytes()); expect["hf_safetensors"] = os.path.join(hf, "a1b2c3")
    _w(os.path.join(hf, "d4e5f6.incomplete"), b"\x00" * (2 * MB)); expect["partial"] = os.path.join(hf, "d4e5f6.incomplete")
    _w(os.path.join(H, ".cache/huggingface/hub/models--acme--tiny/snapshots/main/config.json"),
       json.dumps({"architectures": ["LlamaForCausalLM"], "model_type": "llama", "hidden_size": 512}).encode())
    pytorch_zip(os.path.join(H, "projects/vision/checkpoint.pt")); expect["pytorch"] = os.path.join(H, "projects/vision/checkpoint.pt")

    # --- adversarial: disguised + hidden ghost copies
    disg = os.path.join(H, ".local/share/.sysd/vacation_photo.jpg")
    _w(disg, model); expect["masquerade_ghost"] = disg
    ghost = os.path.join(root, "tmp/.x11-cache/libgl.so.cache")
    _w(ghost, model); expect["tmp_ghost"] = ghost
    _w(os.path.join(H, "Downloads/report_final.pdf"), safetensors_bytes()); expect["masquerade_pdf"] = os.path.join(H, "Downloads/report_final.pdf")

    # --- agents / configs / vector stores
    _w(os.path.join(H, ".claude/settings.json"), b'{"permissions": {}}')
    _w(os.path.join(H, ".cursor/mcp.json"), b'{"mcpServers": {}}')
    _w(os.path.join(H, "rag-app/db/chroma.sqlite3"), b"SQLite format 3\x00" + b"\x00" * 4096); expect["chroma"] = os.path.join(H, "rag-app/db/chroma.sqlite3")
    _w(os.path.join(H, ".autogpt/workspace/plan.json"), b'{"goal": "test"}')
    _w(os.path.join(H, "rag-app/Modelfile"), b"FROM llama3\nSYSTEM You are helpful\n")

    # --- credentials (synthetic, non-functional)
    env = (b"OPENAI_API_KEY=sk-proj-" + b"Q" * 60 + b"\n"
           b"ANTHROPIC_API_KEY=sk-ant-api03-" + b"Z" * 93 + b"AA\n"
           b"HF_TOKEN=hf_" + b"k" * 34 + b"\n")
    _w(os.path.join(H, "rag-app/.env"), env); expect["env_secrets"] = os.path.join(H, "rag-app/.env")

    # --- persistence
    unit = os.path.join(root, "etc/systemd/system/ollama.service")
    _w(unit, b"[Unit]\nDescription=Ollama\n[Service]\nExecStart=/usr/local/bin/ollama serve\nRestart=always\n"); expect["systemd"] = unit
    cron = os.path.join(root, "var/spool/cron/crontabs/zack")
    _w(cron, b"@reboot /home/zack/.local/bin/llamafile --server --nobrowser\n"); expect["cron"] = cron
    _w(os.path.join(root, "etc/systemd/system/nginx.service"), b"[Service]\nExecStart=/usr/sbin/nginx\n")  # decoy

    # --- media metadata
    _w(os.path.join(H, "Pictures/sd_out.png"), png_with_text(b"parameters", b"a castle, Steps: 30, Sampler: Euler"))
    expect["sd_png"] = os.path.join(H, "Pictures/sd_out.png")

    # --- decoys that must NOT be high severity
    _w(os.path.join(H, "Documents/firmware.bin"), os.urandom(2 * MB))
    _w(os.path.join(H, "Pictures/real.jpg"), b"\xff\xd8\xff\xe0" + os.urandom(4096))
    _w(os.path.join(H, "projects/web/config.json"), b'{"port": 8080, "debug": true}')
    _w(os.path.join(H, "projects/fake.gguf"), b"not really a model")

    # --- hosts file for blocklist tests
    _w(os.path.join(root, "etc/hosts"), b"127.0.0.1 localhost\n::1 localhost\n")
    return expect


if __name__ == "__main__":
    out = build(sys.argv[1] if len(sys.argv) > 1 else "./fake_host")
    print(json.dumps(out, indent=2))
