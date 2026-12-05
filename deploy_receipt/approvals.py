"""Aprovações do CI: geração (no pipeline) e leitura (na verificação)."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from .models import Approval, Attestation, Scan, digest_of, repository_of

SCHEMA = "deploy-receipt/approval@v1"


class ApprovalError(Exception):
    pass


SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def parse_severities(text: str) -> set[str]:
    sev = {s.strip().upper() for s in text.split(",") if s.strip()}
    if not sev:
        raise ApprovalError("nenhuma severidade bloqueante informada")
    unknown = sev - SEVERITIES
    if unknown:
        raise ApprovalError(f"severidade desconhecida: {', '.join(sorted(unknown))}")
    return sev


def scan_from_trivy(report_path: Path, fail_severities: set[str], digest: str) -> Scan:
    """Lê um relatório JSON do Trivy, exige que seja DO digest aprovado e aplica as severidades."""
    if not fail_severities or fail_severities - SEVERITIES:
        raise ApprovalError(f"severidades bloqueantes inválidas: {sorted(fail_severities)}")
    try:
        raw = report_path.read_bytes()
        data = json.loads(raw)
    except OSError as e:
        raise ApprovalError(f"não foi possível ler o relatório de scan: {e}") from e
    except json.JSONDecodeError as e:
        raise ApprovalError(f"relatório de scan não é JSON válido: {report_path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("SchemaVersion"), int):
        raise ApprovalError(f"relatório não parece ser do Trivy (sem 'SchemaVersion'): {report_path}")
    # O Trivy omite 'Results' quando não encontra nada analisável (ex.: busybox).
    results = data.get("Results", [])
    if not isinstance(results, list):
        raise ApprovalError(f"relatório do Trivy com 'Results' inválido: {report_path}")

    # O scan precisa ser do digest aprovado, não da tag (que é mutável).
    repo_digests = (data.get("Metadata") or {}).get("RepoDigests") or []
    artifact = str(data.get("ArtifactName", ""))
    if not (any(digest_of(str(rd)) == digest for rd in repo_digests) or artifact.endswith("@" + digest)):
        raise ApprovalError(f"o relatório de scan não corresponde ao digest {digest} ({artifact!r})")

    blocking = 0
    for result in results:
        if not isinstance(result, dict):
            raise ApprovalError("relatório do Trivy com item de 'Results' inválido")
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                raise ApprovalError("relatório do Trivy com vulnerabilidade inválida")
            if str(vuln.get("Severity", "")).upper() in fail_severities:
                blocking += 1
    return Scan(tool="trivy", passed=blocking == 0, report_sha256=hashlib.sha256(raw).hexdigest())


def check_attestation(
    image_ref: str,
    digest: str,
    repo: str,
    signer_workflow: str | None = None,
    source_ref: str | None = None,
) -> Attestation:
    """Confere o atestado de procedência via `gh attestation verify`.

    Fecha em falha: qualquer resultado diferente de sucesso vira FAILED. `--repo` sozinho
    aceita atestado de qualquer workflow/branch do repo; use signer_workflow + source_ref.
    """
    gh = shutil.which("gh")
    if gh is None:
        raise ApprovalError("`gh` não encontrado no PATH; necessário para verificar atestados")
    cmd = [gh, "attestation", "verify", f"oci://{repository_of(image_ref)}@{digest}", "--repo", repo]
    if signer_workflow:
        cmd += ["--signer-workflow", signer_workflow]
    if source_ref:
        cmd += ["--source-ref", source_ref]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (subprocess.TimeoutExpired, OSError):
        return Attestation.FAILED
    return Attestation.VERIFIED if proc.returncode == 0 else Attestation.FAILED


def build_approval(
    service: str,
    image_ref: str,
    digest: str,
    scan: Scan | None,
    attestation: Attestation,
    commit: str | None = None,
    workflow_run: str | None = None,
) -> Approval:
    return Approval(
        service=service,
        image_ref=image_ref,
        digest=digest,
        commit=commit,
        workflow_run=workflow_run,
        scan=scan,
        attestation=attestation,
        approved_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )


def approval_to_dict(a: Approval) -> dict:
    d = asdict(a)
    d["attestation"] = a.attestation.value
    return {"schema": SCHEMA, **d}


def approval_from_dict(d: dict, source: str = "<dict>") -> Approval:
    if not isinstance(d, dict):
        raise ApprovalError(f"{source}: aprovação precisa ser um objeto JSON")
    if d.get("schema") != SCHEMA:
        raise ApprovalError(f"{source}: schema desconhecido {d.get('schema')!r} (esperado {SCHEMA})")
    try:
        raw_scan = d.get("scan")
        if raw_scan is not None and not isinstance(raw_scan, dict):
            raise ValueError("scan precisa ser objeto")
        scan = Scan(**raw_scan) if raw_scan else None
        return Approval(
            service=d["service"],
            image_ref=d["image_ref"],
            digest=d["digest"],
            commit=d.get("commit"),
            workflow_run=d.get("workflow_run"),
            scan=scan,
            attestation=Attestation(d.get("attestation", "missing")),
            approved_at=d.get("approved_at"),
        )
    except (KeyError, TypeError, ValueError) as e:
        raise ApprovalError(f"{source}: aprovação inválida: {e}") from e


def load_approvals(path: Path) -> list[Approval]:
    """Carrega um arquivo .json ou todos os *.json de um diretório. Falha alto em qualquer erro."""
    files = sorted(path.glob("*.json")) if path.is_dir() else [path]
    if not files:
        raise ApprovalError(f"nenhuma aprovação encontrada em {path}")
    out = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise ApprovalError(f"{f}: não foi possível ler: {e}") from e
        items = data if isinstance(data, list) else [data]
        out.extend(approval_from_dict(item, str(f)) for item in items)
    if not out:
        raise ApprovalError(f"nenhuma aprovação encontrada em {path}")
    return out
