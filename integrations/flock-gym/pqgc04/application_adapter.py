"""Exercise the pinned EspressoVM artifact client against fresh F6 sessions.

The public statement carries owned placeholder policy and state digests. Its
context identifies this integration run; the F6 circuit does not establish an
EspressoVM payout statement. Every returned value remains ArtifactAdmission.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import importlib
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys


ESPRESSOVM_COMMIT = "bbc98a0f323f506fc5b92e372a4530a66bbab9f1"
ADAPTER_SHA256 = "e0290f7d7bcccfb8b623f3479de20f000017b1598c3a041075d1230c44345dd2"
PROOF_SYSTEM_SHA256 = "38dd87a2bd4ca778eed5bb383d87b06231cc889c6c2aa7b313c21e1ccfdbd4ce"
CORE_SHA256 = "1ff592b5bc6b6a5acf0b3868e8c0eac4392528bec2ee2be4edcd8185a79b99e8"
CORE_PATH = "integrations/flock-gym/pqgc03/pqgc_session.py"
NETWORK = "staging"
ARTIFACT_FIELDS = set("""schema state statement_id session_id manifest_sha256
context_sha256 profile_id network ciphertext_bytes ciphertext_sha256 handoff_state
request_id transport_verified context_binding evaluator_verdict settlement_authorized
security_qualification""".split())


class ApplicationAdapterError(ValueError):
    """The pinned application client or its admission contract was not valid."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ApplicationAdapterError(message)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _hex(value: object) -> bool:
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _git(repository: Path, arguments: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["git", "-C", str(repository), *arguments],
                              stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ApplicationAdapterError("application checkout inspection failed") from exc


def _check_source(path: Path, expected: str) -> None:
    require(path.is_file() and not path.is_symlink(), "application source must be a regular file")
    require(path.stat().st_size <= 512 * 1024, "application source byte bound")
    require(digest(path.read_bytes()) == expected, "application source digest mismatch")


def _load_pinned(repository: Path, sidecar_root: Path):
    head = _git(repository, ["rev-parse", "HEAD"])
    require(head.returncode == 0 and head.stdout.strip() == ESPRESSOVM_COMMIT.encode("ascii"),
            "application checkout commit mismatch")
    package = repository / "src/espressovm"
    _check_source(package / "artifact_admission.py", ADAPTER_SHA256)
    _check_source(package / "proof_system.py", PROOF_SYSTEM_SHA256)
    _check_source(sidecar_root / CORE_PATH, CORE_SHA256)
    clean = _git(repository, ["diff", "--quiet", "HEAD", "--", "src/espressovm"])
    require(clean.returncode == 0, "application Python sources differ from pinned checkout")
    # Load under a private package name so an ambient espressovm import cannot
    # replace the checked application code or its ProofStatement class.
    package_name = "_pqgc04_espressovm_" + digest(os.fsencode(repository))[:16]
    if package_name not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            package_name, package / "__init__.py", submodule_search_locations=[str(package)])
        require(spec is not None and spec.loader is not None, "application package unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[package_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            sys.modules.pop(package_name, None)
            raise ApplicationAdapterError("application package import failed") from exc
    try:
        adapter = importlib.import_module(package_name + ".artifact_admission")
        proof = importlib.import_module(package_name + ".proof_system")
    except Exception as exc:
        raise ApplicationAdapterError("application client import failed") from exc
    require(Path(adapter.__file__).resolve() == package / "artifact_admission.py"
            and Path(proof.__file__).resolve() == package / "proof_system.py",
            "application module identity mismatch")
    require(adapter.PINNED_CORE_SHA256 == CORE_SHA256, "application core pin mismatch")
    return adapter, proof


class AdapterCase:
    application = "espressovm"
    network = NETWORK

    def __init__(self, adapter, proof, statement, core_script: Path):
        self._adapter = adapter
        self._proof = proof
        self._statement = statement
        self._client = adapter.PqgcArtifactClient(core_script, timeout_seconds=120)
        self.context = adapter.statement_context(statement, network=self.network)
        self.context_sha256 = adapter.statement_context_sha256(statement, network=self.network)
        self.provenance = {
            "repository": "patrickdugan/EspressoVM", "commit": ESPRESSOVM_COMMIT,
            "artifact_admission_sha256": ADAPTER_SHA256,
            "proof_system_sha256": PROOF_SYSTEM_SHA256, "transport_source_sha256": CORE_SHA256,
            "statement_scope": "owned public placeholder context with zero payout",
            "context_binding": "external-context-only", "settlement_authorized": False,
        }

    def safe_receipt(self, result) -> dict:
        require(type(result) is self._adapter.ArtifactAdmission, "application admission type mismatch")
        require(not isinstance(result, self._proof.VerificationVerdict), "application verdict type prohibited")
        record = asdict(result)
        require(set(record) == ARTIFACT_FIELDS, "application admission fields")
        require(record["schema"] == "espressovm-pqgc-artifact-admission/v1"
                and record["state"] == "ARTIFACT_READY_FOR_EVALUATION"
                and record["statement_id"] == self._statement.statement_id
                and record["context_sha256"] == self.context_sha256
                and record["profile_id"] == "F6" and record["network"] == self.network
                and type(record["ciphertext_bytes"]) is int
                and record["ciphertext_bytes"] == 1_013_709_616,
                "application admission identity mismatch")
        require(record["transport_verified"] is True
                and record["context_binding"] == "external-context-only"
                and record["evaluator_verdict"] is None
                and record["settlement_authorized"] is False
                and record["security_qualification"] == "UNVERIFIED",
                "application admission scope upgraded")
        for field in ("session_id", "manifest_sha256", "ciphertext_sha256"):
            require(_hex(record[field]), "application admission digest encoding")
        return record

    def receive(self, manifest: Path, spool: Path, source: Path, *,
                expected_manifest_sha256: str) -> dict:
        result = self._client.receive(
            self._statement, manifest, spool, source,
            expected_manifest_sha256=expected_manifest_sha256,
            expected_profile="F6", expected_network=self.network)
        return self.safe_receipt(result)

    def inspect(self, manifest: Path, spool: Path, *, expected_manifest_sha256: str) -> dict:
        result = self._client.inspect(
            self._statement, manifest, spool, expected_manifest_sha256=expected_manifest_sha256,
            expected_profile="F6", expected_network=self.network)
        return self.safe_receipt(result)

    def claim(self, manifest: Path, spool: Path, *, expected_manifest_sha256: str,
              request_id: str) -> dict:
        result = self._client.claim(
            self._statement, manifest, spool, expected_manifest_sha256=expected_manifest_sha256,
            request_id=request_id, expected_profile="F6", expected_network=self.network)
        return self.safe_receipt(result)


def prepare_case(repo: Path, case: dict, nonce: str, sidecar_root: Path) -> AdapterCase:
    require(type(case) is dict and type(case.get("case_id")) is str
            and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", case["case_id"]) is not None,
            "application case identity")
    require(_hex(case.get("proof_input_sha256")) and _hex(nonce), "application case digest encoding")
    repository = Path(repo).resolve()
    sidecar = Path(sidecar_root).resolve()
    adapter, proof = _load_pinned(repository, sidecar)
    identity = digest(b"pqgc04/application-case/v1\x00" + bytes.fromhex(nonce)
                      + case["case_id"].encode("ascii") + b"\x00"
                      + bytes.fromhex(case["proof_input_sha256"]))
    statement = proof.ProofStatement(
        statement_id="pqgc04-" + identity,
        policy_digest=digest(b"pqgc04 owned placeholder policy/v1"),
        claimed_state_root_hex=digest(b"pqgc04 owned placeholder claimed state/v1"),
        expected_state_root_hex=digest(b"pqgc04 owned placeholder expected state/v1"),
        payout_amount_sats=0,
    )
    return AdapterCase(adapter, proof, statement, sidecar / CORE_PATH)
