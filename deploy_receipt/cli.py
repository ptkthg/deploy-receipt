"""CLI do Recibo de Deploy.

Códigos de saída: 0 verificado · 10 divergente · 11 sem evidência ·
3 erro operacional · 4 aprovação reprovada (approve) · 2 erro de uso (Click).
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import Annotated

import typer

from .approvals import (
    ApprovalError,
    approval_to_dict,
    build_approval,
    check_attestation,
    load_approvals,
    parse_severities,
    scan_from_trivy,
)
from .collector import CollectError, collect, load_inventory
from .models import Approval, Attestation, Policy, Status, is_digest
from .report import build_report, exit_code, render_markdown
from .verifier import verify

EXIT_ERROR = 3
EXIT_APPROVAL_REJECTED = 4

app = typer.Typer(add_completion=False, help="Recibo de Deploy: o que roda na VPS é o que o CI aprovou?")

SignerWorkflow = Annotated[
    str | None,
    typer.Option(help="Workflow que deve ter assinado o atestado, ex.: org/repo/.github/workflows/build.yml"),
]
SourceRef = Annotated[str | None, typer.Option(help="Ref de origem exigida, ex.: refs/heads/main")]


def _die(msg: str, code: int = EXIT_ERROR) -> None:
    typer.secho(f"erro: {msg}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code)


@app.command()
def approve(
    service: Annotated[str, typer.Option(help="Nome do serviço no compose")],
    image: Annotated[str, typer.Option(help="Referência publicada, ex.: ghcr.io/org/app:1.0")],
    digest: Annotated[str, typer.Option(help="Digest do manifesto publicado (sha256:...)")],
    scan_report: Annotated[Path | None, typer.Option(help="Relatório JSON do Trivy (do digest)")] = None,
    fail_severity: Annotated[str, typer.Option(help="Severidades que reprovam o scan")] = "CRITICAL",
    attestation_repo: Annotated[
        str | None, typer.Option(help="owner/repo para `gh attestation verify`")
    ] = None,
    signer_workflow: SignerWorkflow = None,
    source_ref: SourceRef = None,
    allow_failed: Annotated[
        bool, typer.Option(help="Gravar a aprovação mesmo com scan/atestado reprovado (sai com 0)")
    ] = False,
    commit: Annotated[str | None, typer.Option(envvar="GITHUB_SHA")] = None,
    workflow_run: Annotated[str | None, typer.Option(envvar="GITHUB_RUN_ID")] = None,
    out: Annotated[Path, typer.Option(help="Arquivo de saída")] = Path("approval.json"),
) -> None:
    """Gera o approval.json no pipeline (identidade = digest)."""
    if not is_digest(digest):
        _die(f"digest inválido: {digest!r}")
    try:
        sev = parse_severities(fail_severity)
        scan = scan_from_trivy(scan_report, sev, digest) if scan_report else None
        att = (
            check_attestation(image, digest, attestation_repo, signer_workflow, source_ref)
            if attestation_repo
            else Attestation.MISSING
        )
        a = build_approval(service, image, digest, scan, att, commit, workflow_run)
        out.write_text(json.dumps(approval_to_dict(a), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except (ApprovalError, OSError, ValueError) as e:
        _die(str(e))

    scan_label = "ausente" if scan is None else "ok" if scan.passed else "REPROVADO"
    typer.echo(f"aprovação gravada em {out}: {service} {digest[:19]}… scan={scan_label} atestado={att.value}")
    rejected = (scan is not None and not scan.passed) or att is Attestation.FAILED
    if rejected and not allow_failed:
        _die(
            "scan ou atestado reprovado: a aprovação foi gravada como evidência, mas o job falha",
            EXIT_APPROVAL_REJECTED,
        )


def _recheck_attestations(
    approvals: list[Approval], repo: str, signer_workflow: str | None, source_ref: str | None
) -> list[Approval]:
    """Não confia no campo `attestation` do JSON: reconfere cada digest na hora."""
    cache: dict[tuple[str, str], Attestation] = {}
    out = []
    for a in approvals:
        key = (a.image_ref, a.digest)
        if key not in cache:
            cache[key] = check_attestation(a.image_ref, a.digest, repo, signer_workflow, source_ref)
        out.append(replace(a, attestation=cache[key]))
    return out


@app.command("verify")
def verify_cmd(
    approvals: Annotated[Path, typer.Option(help="approval.json ou diretório com aprovações")],
    hosts: Annotated[Path, typer.Option(help="Inventário hosts.yaml")],
    out: Annotated[Path, typer.Option(help="Diretório de saída")] = Path("out"),
    require_attestation: Annotated[
        bool, typer.Option(help="Exigir atestado de procedência (reconferido via gh)")
    ] = False,
    attestation_repo: Annotated[
        str | None, typer.Option(help="owner/repo para reconferir atestados com `gh`")
    ] = None,
    signer_workflow: SignerWorkflow = None,
    source_ref: SourceRef = None,
    no_require_scan: Annotated[bool, typer.Option(help="Não exigir scan aprovado")] = False,
    explain: Annotated[bool, typer.Option(help="Gerar explicação com Claude")] = False,
    fail_on: Annotated[str, typer.Option(help="Estados que falham o comando")] = "divergente,sem_evidencia",
) -> None:
    """Compara o digest aprovado com o digest em execução em cada VPS (somente leitura)."""
    try:
        fail_set = {Status(s.strip()) for s in fail_on.split(",") if s.strip()}
    except ValueError:
        fail_set = set()
    if not fail_set or Status.VERIFIED in fail_set:
        _die(f"--fail-on inválido: {fail_on!r} (use divergente e/ou sem_evidencia)")
    if require_attestation and not attestation_repo:
        _die("--require-attestation exige --attestation-repo: o atestado do JSON não é prova")

    try:
        approved = load_approvals(approvals)
        inventory = load_inventory(hosts)
        if attestation_repo:
            approved = _recheck_attestations(approved, attestation_repo, signer_workflow, source_ref)
        policy = Policy(require_attestation=require_attestation, require_scan=not no_require_scan)
        findings = verify(approved, collect(inventory), policy)
        report = build_report(findings, policy)

        out.mkdir(parents=True, exist_ok=True)
        (out / "report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        md = render_markdown(report)
        # O relatório determinístico é gravado antes da IA: falha dela nunca o impede.
        (out / "report.md").write_text(md, encoding="utf-8")
    except (ApprovalError, CollectError, OSError, ValueError) as e:
        _die(str(e))
    except Exception as e:  # noqa: BLE001 - erro inesperado sai com código próprio, nunca como veredito
        _die(f"erro inesperado ({type(e).__name__}): {e}")

    if explain:
        from .explainer import ExplainError
        from .explainer import explain as run_explain

        try:
            md += "\n## O que isso significa\n\n" + run_explain(report) + "\n"
            (out / "report.md").write_text(md, encoding="utf-8")
        except ExplainError as e:
            typer.secho(f"aviso: explicação por IA indisponível: {e}", fg=typer.colors.YELLOW, err=True)
        except Exception as e:  # noqa: BLE001 - IA é opcional; o veredito e o exit code não dependem dela
            typer.secho(
                f"aviso: erro inesperado na explicação por IA ({type(e).__name__}: {e})",
                fg=typer.colors.YELLOW,
                err=True,
            )

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        try:
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write(md)
        except OSError as e:
            typer.secho(
                f"aviso: não foi possível escrever o Job Summary: {e}", fg=typer.colors.YELLOW, err=True
            )

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    typer.echo(md)
    raise typer.Exit(exit_code(findings, fail_set))


if __name__ == "__main__":
    app()
