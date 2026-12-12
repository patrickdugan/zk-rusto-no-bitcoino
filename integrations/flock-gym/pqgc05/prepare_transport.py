"""Generate a W5-only PQGC-03 staging transport. The original file stays frozen."""
import hashlib
from pathlib import Path
import sys

BASE = "1ff592b5bc6b6a5acf0b3868e8c0eac4392528bec2ee2be4edcd8185a79b99e8"
PROFILE = """PROFILES = {
    "W5": {
        "id": "W5", "backend_id": "GSV-Half-Gates-AES-CCR",
        "source_commit": "7dfe7b49ec86da49ca4d88652937998d251cbb2a",
        "verifier_base": "c206024010dd04d505f89e2802d5b4b87a0e8574",
        "spec_sha256": "a7ded230f71d21671acd425da3018fd1f295950671cccbe11f30919a2332d181",
        "gates": 1203420965, "ands": 334211684, "emitted_blocks": 334211436, "bytes_per_block": 16,
        "ciphertext_bytes": 5347382976, "input_bits": 112358,
        "output_bits": 1, "acceptance_bit": 0,
    },
}
"""


def generate():
    data = (Path(__file__).resolve().parents[1] / "pqgc03/pqgc_session.py").read_bytes()
    if hashlib.sha256(data).hexdigest() != BASE:
        raise ValueError("expected frozen PQGC-03 source with LF endings")
    text = data.decode()
    text = text[:text.index("PROFILES = {")] + PROFILE + text[text.index("class SessionError"):]
    for old, new in (
        ('receipt["source_commit"] == SOURCE_COMMIT', 'receipt["source_commit"] == profile["source_commit"]'),
        ('receipt["mode"] == "full-composition"', 'receipt["mode"] == "direct-sparse-w5"'),
        ('2**31, "ciphertext size"', '5347382976, "ciphertext size"'),
        ('"proof_payload_bytes": p["input_bytes"]', '"proof_payload_bytes": 11764'),
        ('max_session_bytes: int = 2 * 1024**3', 'max_session_bytes: int = 5347382976'),
        ('max_spool_bytes: int = 4 * 1024**3', 'max_spool_bytes: int = 6 * 1024**3'),
        ('("F6", "F2")', '("W5",)'),
        ('= "F6"', '= "W5"'), ('default="F6"', 'default="W5"'),
    ):
        if old not in text:
            raise ValueError(old)
        text = text.replace(old, new)
    compile(text, "w5.py", "exec")
    return text.encode()


if __name__ == "__main__":
    script = generate()
    Path(sys.argv[1]).write_bytes(script)
    print(hashlib.sha256(script).hexdigest())
