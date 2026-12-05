"""Tipos de dados do Recibo de Deploy.

A identidade de uma imagem é sempre o digest do manifesto (sha256:...), nunca a tag.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class Status(StrEnum):
    VERIFIED = "verificado"
    DIVERGENT = "divergente"
    NO_EVIDENCE = "sem_evidencia"


class Attestation(StrEnum):
    VERIFIED = "verified"
    MISSING = "missing"
    FAILED = "failed"


def is_digest(value: str) -> bool:
    return bool(DIGEST_RE.match(value))


def repository_of(image_ref: str) -> str:
    """'registry:5000/team/app:1.0@sha256:..' -> 'registry:5000/team/app'."""
    ref = image_ref.split("@", 1)[0]
    head, slash, last = ref.rpartition("/")
    if ":" in last:
        last = last.split(":", 1)[0]
    return f"{head}{slash}{last}"


def digest_of(repo_digest: str) -> str | None:
    """'registry/app@sha256:...' -> 'sha256:...' (ou None se não for válido)."""
    _, sep, digest = repo_digest.rpartition("@")
    if not sep or not is_digest(digest):
        return None
    return digest


@dataclass(frozen=True)
class Scan:
    tool: str
    passed: bool
    report_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.passed, bool):
            raise ValueError(f"scan.passed precisa ser booleano, veio {self.passed!r}")
        if not isinstance(self.tool, str) or not self.tool:
            raise ValueError("scan.tool precisa ser texto não vazio")


@dataclass(frozen=True)
class Approval:
    """O que o pipeline analisou e aprovou."""

    service: str
    image_ref: str
    digest: str
    commit: str | None = None
    workflow_run: str | None = None
    scan: Scan | None = None
    attestation: Attestation = Attestation.MISSING
    approved_at: str | None = None

    def __post_init__(self) -> None:
        for name in ("service", "image_ref"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"aprovação com '{name}' inválido: {value!r}")
        if not isinstance(self.attestation, Attestation):
            raise ValueError(f"atestado inválido: {self.attestation!r}")
        if not isinstance(self.digest, str) or not is_digest(self.digest):
            raise ValueError(f"digest inválido na aprovação de '{self.service}': {self.digest!r}")


@dataclass(frozen=True)
class RunningContainer:
    """O que está de fato rodando num host."""

    service: str
    container: str
    image_ref: str
    image_id: str
    repo_digests: tuple[str, ...] = ()


@dataclass(frozen=True)
class HostObservation:
    host: str
    reachable: bool
    containers: tuple[RunningContainer, ...] = ()
    error: str | None = None
    # Serviços que o host deve rodar; None = todos os serviços aprovados.
    expected_services: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Finding:
    host: str
    service: str
    status: Status
    image_ref: str | None = None
    running_digest: str | None = None
    approved_digest: str | None = None
    missing_evidence: tuple[str, ...] = ()
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "service": self.service,
            "status": self.status.value,
            "image_ref": self.image_ref,
            "running_digest": self.running_digest,
            "approved_digest": self.approved_digest,
            "missing_evidence": list(self.missing_evidence),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Policy:
    require_attestation: bool = False
    require_scan: bool = True
