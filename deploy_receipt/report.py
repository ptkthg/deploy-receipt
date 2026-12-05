"""Relatório determinístico (JSON + Markdown) e código de saída."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import UTC, datetime

from . import __version__
from .models import Finding, Policy, Status

SCHEMA = "deploy-receipt/report@v1"

ICON = {Status.VERIFIED: "✅", Status.DIVERGENT: "❌", Status.NO_EVIDENCE: "⚠️"}

EVIDENCE_LABEL = {
    "approval": "aprovação do CI",
    "registry_digest": "digest de registry",
    "scan": "scan aprovado",
    "attestation": "atestado de procedência",
    "host_collection": "coleta no host",
    "running_containers": "containers em execução",
    "running_service": "serviço em execução",
}


def build_report(findings: list[Finding], policy: Policy, generated_at: str | None = None) -> dict:
    counts = Counter(f.status.value for f in findings)
    body = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "generated_at": generated_at or datetime.now(UTC).isoformat(timespec="seconds"),
        "policy": {"require_attestation": policy.require_attestation, "require_scan": policy.require_scan},
        "summary": {s.value: counts.get(s.value, 0) for s in Status},
        "findings": [f.to_dict() for f in findings],
    }
    body["sha256"] = content_hash(body)
    return body


def content_hash(report: dict) -> str:
    """Hash do conteúdo verificável (exclui o timestamp e o próprio hash)."""
    stable = {k: v for k, v in report.items() if k not in ("generated_at", "sha256")}
    return hashlib.sha256(json.dumps(stable, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def md_cell(value: object) -> str:
    """Escapa texto vindo dos hosts para não forjar linhas/colunas na tabela Markdown."""
    text = " ".join(str(value).split())  # remove quebras de linha e tabs
    for ch in "\\|`<>*_[]":
        text = text.replace(ch, "\\" + ch)
    return text


# Falhas de coleta sempre falham o comando, independentemente de --fail-on.
ALWAYS_FAIL = {"host_collection", "running_containers", "running_service"}


def _short(d: str | None) -> str:
    return d[7:19] if d else "—"


def render_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Recibo de Deploy",
        "",
        f"Gerado em `{report['generated_at']}` · hash `{report['sha256'][:16]}`",
        "",
        f"**{s['verificado']} verificado · {s['divergente']} divergente · "
        f"{s['sem_evidencia']} sem evidência**",
        "",
        "| Host | Serviço | Estado | Rodando | Aprovado | Evidência faltante |",
        "|---|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        status = Status(f["status"])
        missing = ", ".join(EVIDENCE_LABEL.get(m, m) for m in f["missing_evidence"]) or "—"
        lines.append(
            f"| {md_cell(f['host'])} | {md_cell(f['service'])} | {ICON[status]} {status.value} | "
            f"`{_short(f['running_digest'])}` | `{_short(f['approved_digest'])}` | {missing} |"
        )
    problems = [f for f in report["findings"] if f["status"] != Status.VERIFIED.value]
    if problems:
        lines += ["", "## Detalhes"]
        for f in problems:
            lines.append(f"- **{md_cell(f['host'])} / {md_cell(f['service'])}**: {md_cell(f['detail'])}")
            if f["running_digest"]:
                lines.append(f"  - rodando: `{f['running_digest']}`")
            if f["approved_digest"]:
                lines.append(f"  - aprovado: `{f['approved_digest']}`")
    return "\n".join(lines) + "\n"


EXIT_OK = 0
EXIT_DIVERGENT = 10
EXIT_NO_EVIDENCE = 11


def exit_code(findings: list[Finding], fail_on: set[Status]) -> int:
    """0 = tudo verificado; 10 = divergente; 11 = sem evidência.

    Códigos distintos de 1 (traceback) e 2 (erro de uso do Click) para não haver ambiguidade.
    """
    statuses = {f.status for f in findings}
    if not findings:
        return EXIT_NO_EVIDENCE  # nada verificado não é sucesso
    if Status.DIVERGENT in statuses and Status.DIVERGENT in fail_on:
        return EXIT_DIVERGENT
    if any(ALWAYS_FAIL & set(f.missing_evidence) for f in findings):
        return EXIT_NO_EVIDENCE
    if Status.NO_EVIDENCE in statuses and Status.NO_EVIDENCE in fail_on:
        return EXIT_NO_EVIDENCE
    return EXIT_OK
