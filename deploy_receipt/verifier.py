"""Verificação pura: aprovações do CI x observações das VPS -> achados.

Sem I/O. Regra de ouro: na dúvida, nunca "verificado".
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from .models import (
    Approval,
    Attestation,
    Finding,
    HostObservation,
    Policy,
    RunningContainer,
    Status,
    digest_of,
)


def verify(
    approvals: Iterable[Approval],
    observations: Iterable[HostObservation],
    policy: Policy,
) -> list[Finding]:
    by_service: dict[str, list[Approval]] = defaultdict(list)
    for a in approvals:
        by_service[a.service].append(a)

    findings: list[Finding] = []
    for obs in observations:
        if not obs.reachable:
            findings.append(
                Finding(
                    host=obs.host,
                    service="*",
                    status=Status.NO_EVIDENCE,
                    missing_evidence=("host_collection",),
                    detail=f"coleta falhou: {obs.error or 'erro desconhecido'}",
                )
            )
            continue
        if not obs.containers:
            findings.append(
                Finding(
                    host=obs.host,
                    service="*",
                    status=Status.NO_EVIDENCE,
                    missing_evidence=("running_containers",),
                    detail="nenhum container do projeto encontrado no host",
                )
            )
            continue
        for c in obs.containers:
            findings.append(_check_container(obs.host, c, by_service.get(c.service, []), policy))

        # Serviço aprovado que não está rodando não pode sumir do relatório.
        expected = obs.expected_services if obs.expected_services is not None else tuple(by_service)
        running = {c.service for c in obs.containers}
        for service in sorted(set(expected) - running):
            approved = by_service.get(service, [])
            findings.append(
                Finding(
                    host=obs.host,
                    service=service,
                    status=Status.NO_EVIDENCE,
                    approved_digest=approved[0].digest if approved else None,
                    missing_evidence=("running_service",),
                    detail="serviço esperado não está em execução no host",
                )
            )

    return sorted(findings, key=lambda f: (f.host, f.service))


def _check_container(host: str, c: RunningContainer, approvals: list[Approval], policy: Policy) -> Finding:
    running = [d for d in (digest_of(rd) for rd in c.repo_digests) if d]
    base = dict(host=host, service=c.service, image_ref=c.image_ref)

    if not approvals:
        return Finding(
            **base,
            status=Status.NO_EVIDENCE,
            running_digest=running[0] if running else None,
            missing_evidence=("approval",),
            detail="nenhuma aprovação do CI para este serviço",
        )

    if not running:
        return Finding(
            **base,
            status=Status.NO_EVIDENCE,
            approved_digest=approvals[0].digest,
            missing_evidence=("registry_digest",),
            detail="imagem sem digest de registry (provável build local ou retag)",
        )

    matches = [a for a in approvals if a.digest in running]
    if not matches:
        return Finding(
            **base,
            status=Status.DIVERGENT,
            running_digest=running[0],
            approved_digest=approvals[0].digest,
            detail="digest em execução difere do aprovado pelo pipeline",
        )

    # Várias aprovações do mesmo digest: todas precisam estar limpas (independe de ordem).
    match = matches[0]
    missing: list[str] = []
    if policy.require_scan and any(a.scan is None or not a.scan.passed for a in matches):
        missing.append("scan")
    if any(a.attestation is Attestation.FAILED for a in matches) or (
        policy.require_attestation and any(a.attestation is not Attestation.VERIFIED for a in matches)
    ):
        missing.append("attestation")

    return Finding(
        **base,
        status=Status.NO_EVIDENCE if missing else Status.VERIFIED,
        running_digest=match.digest,
        approved_digest=match.digest,
        missing_evidence=tuple(missing),
        detail="evidência incompleta" if missing else "digest aprovado e evidência completa",
    )
