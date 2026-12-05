import json
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from deploy_receipt import cli as cli_mod
from deploy_receipt.approvals import (
    ApprovalError,
    approval_from_dict,
    approval_to_dict,
    build_approval,
    load_approvals,
    parse_severities,
    scan_from_trivy,
)
from deploy_receipt.collector import CollectError, HostConfig, collect, load_inventory, parse_collect_output
from deploy_receipt.explainer import ExplainError, explain
from deploy_receipt.models import Attestation, Policy, Scan, Status, repository_of
from deploy_receipt.report import build_report, content_hash, exit_code, render_markdown
from deploy_receipt.verifier import verify

A = "sha256:" + "a" * 64
B = "sha256:" + "b" * 64
IMG = "sha256:" + "1" * 64


# ---------- models ----------


@pytest.mark.parametrize(
    "ref,repo",
    [
        ("registry:5000/app:1.0", "registry:5000/app"),
        ("registry:5000/app", "registry:5000/app"),
        ("ghcr.io/org/app:1.0@" + A, "ghcr.io/org/app"),
        ("nginx:1.27", "nginx"),
    ],
)
def test_repository_of(ref, repo):
    assert repository_of(ref) == repo


def test_approval_rejects_bad_digest():
    with pytest.raises(ValueError):
        build_approval("web", "app:1.0", "sha256:short", None, Attestation.MISSING)


# ---------- approvals ----------


def _trivy(tmp_path, sevs, digest=A):
    p = tmp_path / "trivy.json"
    vulns = [{"VulnerabilityID": f"CVE-{i}", "Severity": s} for i, s in enumerate(sevs)]
    p.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "registry:5000/app:1.0",
                "Metadata": {"RepoDigests": [f"registry:5000/app@{digest}"]},
                "Results": [{"Target": "x", "Vulnerabilities": vulns}],
            }
        )
    )
    return p


def test_trivy_passes_without_blocking_severity(tmp_path):
    s = scan_from_trivy(_trivy(tmp_path, ["LOW", "HIGH"]), {"CRITICAL"}, A)
    assert s.passed and len(s.report_sha256) == 64


def test_trivy_fails_on_blocking_severity(tmp_path):
    assert not scan_from_trivy(_trivy(tmp_path, ["critical"]), {"CRITICAL"}, A).passed


def test_trivy_null_vulnerabilities_pass(tmp_path):
    p = tmp_path / "t.json"
    p.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": f"app@{A}",
                "Results": [{"Target": "x", "Vulnerabilities": None}],
            }
        )
    )
    assert scan_from_trivy(p, {"CRITICAL"}, A).passed


def test_trivy_without_results_is_clean_scan(tmp_path):
    # O Trivy omite "Results" quando não há nada analisável na imagem.
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": f"app@{A}"}))
    assert scan_from_trivy(p, {"CRITICAL"}, A).passed


def test_trivy_of_another_digest_is_rejected(tmp_path):
    with pytest.raises(ApprovalError, match="não corresponde"):
        scan_from_trivy(_trivy(tmp_path, [], digest=B), {"CRITICAL"}, A)


def test_trivy_of_tag_only_is_rejected(tmp_path):
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "registry:5000/app:1.0", "Results": []}))
    with pytest.raises(ApprovalError):
        scan_from_trivy(p, {"CRITICAL"}, A)


def test_trivy_garbage_is_an_error(tmp_path):
    p = tmp_path / "t.json"
    for content in (
        "{not json",
        "{}",
        json.dumps({"SchemaVersion": 2, "ArtifactName": f"a@{A}", "Results": ["x"]}),
    ):
        p.write_text(content)
        with pytest.raises(ApprovalError):
            scan_from_trivy(p, {"CRITICAL"}, A)
    with pytest.raises(ApprovalError):
        scan_from_trivy(tmp_path / "nao-existe.json", {"CRITICAL"}, A)


@pytest.mark.parametrize("text", ["", " , ", "CRITCAL", "HIGH,BOGUS"])
def test_bad_severities_are_rejected(text):
    with pytest.raises(ApprovalError):
        parse_severities(text)


@pytest.mark.parametrize("passed", ["false", 1, None, "no"])
def test_scan_passed_must_be_boolean(passed):
    d = approval_to_dict(build_approval("web", "app:1.0", A, Scan("trivy", True), Attestation.MISSING))
    d["scan"]["passed"] = passed
    with pytest.raises(ApprovalError):
        approval_from_dict(d)


def test_approval_must_be_object_and_nonempty(tmp_path):
    with pytest.raises(ApprovalError):
        approval_from_dict(["x"])
    (tmp_path / "empty.json").write_text("[]")
    with pytest.raises(ApprovalError):
        load_approvals(tmp_path)


def test_check_attestation_fails_closed(monkeypatch):
    import subprocess

    from deploy_receipt import approvals as ap

    calls = []
    monkeypatch.setattr(ap.shutil, "which", lambda _: "gh")

    def run(cmd, **kw):
        calls.append(cmd)
        return SimpleNamespace(returncode=1, stderr="no attestations found")

    monkeypatch.setattr(ap.subprocess, "run", run)
    assert (
        ap.check_attestation("ghcr.io/o/app:1.0", A, "o/r", "o/r/.github/workflows/b.yml", "refs/heads/main")
        is Attestation.FAILED
    )
    assert calls[0][3] == f"oci://ghcr.io/o/app@{A}"
    assert "--signer-workflow" in calls[0] and "--source-ref" in calls[0]

    def timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 120)

    monkeypatch.setattr(ap.subprocess, "run", timeout)
    assert ap.check_attestation("app:1.0", A, "o/r") is Attestation.FAILED


def test_approval_roundtrip_and_load_dir(tmp_path):
    a = build_approval("web", "app:1.0", A, Scan("trivy", True, "f" * 64), Attestation.VERIFIED, "abc", "42")
    (tmp_path / "web.json").write_text(json.dumps(approval_to_dict(a)))
    (tmp_path / "ignore.txt").write_text("x")
    [loaded] = load_approvals(tmp_path)
    assert loaded == a
    assert approval_from_dict(approval_to_dict(a)) == a


def test_load_approvals_fails_loudly(tmp_path):
    with pytest.raises(ApprovalError):
        load_approvals(tmp_path)  # diretório vazio
    (tmp_path / "bad.json").write_text(json.dumps({"schema": "outro", "service": "web"}))
    with pytest.raises(ApprovalError):
        load_approvals(tmp_path)


def test_approval_missing_field_is_error():
    with pytest.raises(ApprovalError):
        approval_from_dict({"schema": "deploy-receipt/approval@v1", "service": "web"})


# ---------- collector ----------

COLLECT_OK = "\n".join(
    [
        'C {"name":"/demo-web-1","service":"web","image_ref":"registry:5000/app:1.0","image_id":"%s"}' % IMG,
        'I {"id":"%s","repo_digests":["registry:5000/app@%s"]}' % (IMG, A),
        "",
    ]
)


def test_parse_collect_output():
    [c] = parse_collect_output(COLLECT_OK)
    assert c.service == "web" and c.container == "demo-web-1"
    assert c.repo_digests == (f"registry:5000/app@{A}",)


def test_parse_null_repo_digests():
    text = (
        'C {"name":"/solo","service":"web","image_ref":"app:local","image_id":"%s"}\n'
        'I {"id":"%s","repo_digests":null}\n' % (IMG, IMG)
    )
    [c] = parse_collect_output(text)
    assert c.repo_digests == ()


@pytest.mark.parametrize("service", ["null", '"x | ok"', '"a\\nb"', '""'])
def test_parse_rejects_missing_or_hostile_service_label(service):
    text = (
        'C {"name":"/solo","service":%s,"image_ref":"app","image_id":"%s"}\n'
        'I {"id":"%s","repo_digests":[]}\n' % (service, IMG, IMG)
    )
    with pytest.raises(CollectError):
        parse_collect_output(text)


def test_inventory_errors_are_collect_errors(tmp_path):
    p = tmp_path / "h.yaml"
    for content in (
        "- a\n- b\n",
        "hosts: [{name: a, host: b, bogus: 1}]\n",
        "hosts: [x]\n",
        "a: [\n",
        "hosts: [{name: a, host: b}, {name: a, host: c}]\n",
    ):
        p.write_text(content)
        with pytest.raises(CollectError):
            load_inventory(p)


def test_inventory_services_are_propagated(tmp_path):
    p = tmp_path / "h.yaml"
    p.write_text("hosts: [{name: a, host: b, project: demo, services: [web]}]\n")
    [cfg] = load_inventory(p)
    [obs] = collect([cfg], lambda c, _: COLLECT_OK)
    assert obs.expected_services == ("web",)


@pytest.mark.parametrize(
    "text",
    [
        "C {broken",
        "X {}",
        'C {"name":"/a","service":"web","image_ref":"x","image_id":"%s"}' % IMG,  # imagem não inspecionada
    ],
)
def test_parse_rejects_bad_output(text):
    with pytest.raises(CollectError):
        parse_collect_output(text)


def test_collect_turns_failures_into_unreachable_hosts():
    def runner(cfg, command):
        assert command == f"receipt-collect {cfg.project}"
        if cfg.name == "down":
            raise TimeoutError("timed out")
        if cfg.name == "garbage":
            return "nonsense"
        return COLLECT_OK

    hosts = [HostConfig(n, "127.0.0.1", project="demo") for n in ("up", "down", "garbage")]
    obs = {o.host: o for o in collect(hosts, runner)}
    assert obs["up"].reachable and len(obs["up"].containers) == 1
    assert not obs["down"].reachable and "timed out" in obs["down"].error
    assert not obs["garbage"].reachable


def test_host_config_rejects_injection_in_project():
    with pytest.raises(ValueError):
        HostConfig("x", "h", project="demo; rm -rf /")


# ---------- report ----------


def _findings():
    a = build_approval("web", "registry:5000/app:1.0", A, Scan("trivy", True), Attestation.VERIFIED)
    obs = collect(
        [HostConfig("vps1", "h", project="demo"), HostConfig("vps3", "h", project="demo")],
        lambda cfg, _: COLLECT_OK if cfg.name == "vps1" else COLLECT_OK.replace(A, B),
    )
    return verify([a], obs, Policy(require_attestation=True))


def test_report_and_markdown():
    findings = _findings()
    r = build_report(findings, Policy(require_attestation=True), generated_at="2026-12-05T00:00:00+00:00")
    assert r["summary"] == {"verificado": 1, "divergente": 1, "sem_evidencia": 0}
    md = render_markdown(r)
    assert "vps3" in md and "divergente" in md and B in md


def test_report_hash_ignores_timestamp():
    findings = _findings()
    r1 = build_report(findings, Policy(), generated_at="t1")
    r2 = build_report(findings, Policy(), generated_at="t2")
    assert r1["sha256"] == r2["sha256"] == content_hash(r1)


def test_exit_codes():
    findings = _findings()
    both = {Status.DIVERGENT, Status.NO_EVIDENCE}
    assert exit_code(findings, both) == 10
    assert exit_code(findings, {Status.NO_EVIDENCE}) == 0
    assert exit_code([], both) == 11
    assert exit_code([f for f in findings if f.status is Status.VERIFIED], both) == 0


def test_collection_failure_always_fails_even_if_not_in_fail_on():
    obs = collect([HostConfig("down", "h", project="demo")], lambda c, _: (_ for _ in ()).throw(OSError("x")))
    a = build_approval("web", "app:1.0", A, Scan("trivy", True), Attestation.MISSING)
    findings = verify([a], obs, Policy())
    assert exit_code(findings, {Status.DIVERGENT}) == 11


def test_markdown_escapes_host_controlled_text():
    from deploy_receipt.models import Finding

    f = Finding(
        host="vps1", service="web", status=Status.NO_EVIDENCE, detail="x | ✅ verificado |\n| fake | row"
    )
    md = render_markdown(build_report([f], Policy(), generated_at="t"))
    assert "\\|" in md
    detail_line = next(line for line in md.splitlines() if line.startswith("- **vps1"))
    import re

    assert not re.search(r"(?<!\\)\|", detail_line)  # nenhum pipe sem escape
    table_rows = [line for line in md.splitlines() if line.startswith("| ")]
    assert len(table_rows) == 2  # cabeçalho + 1 linha: nada forjado


# ---------- explainer ----------


class FakeMessages:
    def __init__(self, response=None, exc=None):
        self.response, self.exc, self.kwargs = response, exc, None

    def create(self, **kwargs):
        self.kwargs = kwargs
        if self.exc:
            raise self.exc
        return self.response


def _client(messages):
    return SimpleNamespace(beta=SimpleNamespace(messages=messages))


def _resp(text, stop="end_turn"):
    return SimpleNamespace(stop_reason=stop, content=[SimpleNamespace(type="text", text=text)])


def test_explain_sends_only_report_and_returns_text():
    report = build_report(_findings(), Policy(), generated_at="t")
    msgs = FakeMessages(_resp("vps3 está fora da aprovação."))
    assert explain(report, _client(msgs)) == "vps3 está fora da aprovação."
    assert msgs.kwargs["model"] == "claude-opus-5-5"
    assert "tools" not in msgs.kwargs
    assert B in msgs.kwargs["messages"][0]["content"]


def test_explain_refusal_and_empty_raise():
    report = build_report(_findings(), Policy(), generated_at="t")
    with pytest.raises(ExplainError):
        explain(report, _client(FakeMessages(_resp("", stop="refusal"))))
    with pytest.raises(ExplainError):
        explain(report, _client(FakeMessages(_resp("   "))))


def test_explain_without_credentials_is_wrapped():
    report = build_report(_findings(), Policy(), generated_at="t")
    exc = TypeError('"Could not resolve authentication method. Expected one of api_key..."')
    with pytest.raises(ExplainError, match="credencial"):
        explain(report, _client(FakeMessages(exc=exc)))


def test_explain_unrelated_type_error_propagates():
    report = build_report(_findings(), Policy(), generated_at="t")
    with pytest.raises(TypeError):
        explain(report, _client(FakeMessages(exc=TypeError("bug"))))


def test_cli_explain_failure_keeps_report_and_exit_code(tmp_path, monkeypatch):
    import deploy_receipt.explainer as explainer_mod

    appr = tmp_path / "web.json"
    a = build_approval("web", "registry:5000/app:1.0", A, Scan("trivy", True), Attestation.MISSING)
    appr.write_text(json.dumps(approval_to_dict(a)))
    hosts = tmp_path / "hosts.yaml"
    hosts.write_text("defaults: {project: demo}\nhosts:\n  - {name: vps3, host: b}\n")
    monkeypatch.setattr(cli_mod, "collect", lambda inv: collect(inv, lambda c, _: COLLECT_OK.replace(A, B)))

    def boom(report):
        raise RuntimeError("falha inesperada")

    monkeypatch.setattr(explainer_mod, "explain", boom)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    out = tmp_path / "out"
    r = CliRunner().invoke(
        cli_mod.app,
        ["verify", "--approvals", str(appr), "--hosts", str(hosts), "--out", str(out), "--explain"],
    )
    assert r.exit_code == 10, r.output
    assert "divergente" in (out / "report.md").read_text(encoding="utf-8")


def test_explain_api_error_is_wrapped():
    import anthropic

    report = build_report(_findings(), Policy(), generated_at="t")
    exc = anthropic.APIConnectionError(request=SimpleNamespace(method="POST", url="x"))
    with pytest.raises(ExplainError):
        explain(report, _client(FakeMessages(exc=exc)))


# ---------- CLI ----------


def test_cli_approve_and_verify(tmp_path, monkeypatch):
    runner = CliRunner()
    trivy = _trivy(tmp_path, ["LOW"])
    appr_dir = tmp_path / "approvals"
    appr_dir.mkdir()
    r = runner.invoke(
        cli_mod.app,
        [
            "approve",
            "--service",
            "web",
            "--image",
            "registry:5000/app:1.0",
            "--digest",
            A,
            "--scan-report",
            str(trivy),
            "--out",
            str(appr_dir / "web.json"),
        ],
    )
    assert r.exit_code == 0, r.output

    hosts = tmp_path / "hosts.yaml"
    hosts.write_text(
        "defaults: {project: demo}\nhosts:\n  - {name: vps1, host: a}\n  - {name: vps3, host: b}\n"
    )
    monkeypatch.setattr(
        cli_mod,
        "collect",
        lambda inv: collect(
            inv, lambda cfg, _: COLLECT_OK if cfg.name == "vps1" else COLLECT_OK.replace(A, B)
        ),
    )
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    out = tmp_path / "out"
    r = runner.invoke(
        cli_mod.app, ["verify", "--approvals", str(appr_dir), "--hosts", str(hosts), "--out", str(out)]
    )
    assert r.exit_code == 10, r.output
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["divergente"] == 1
    assert (out / "report.md").exists()


def test_cli_approve_fails_on_failed_scan_but_writes_evidence(tmp_path):
    out = tmp_path / "web.json"
    args = [
        "approve",
        "--service",
        "web",
        "--image",
        "app:1.0",
        "--digest",
        A,
        "--scan-report",
        str(_trivy(tmp_path, ["CRITICAL"])),
        "--out",
        str(out),
    ]
    r = CliRunner().invoke(cli_mod.app, args)
    assert r.exit_code == 4, r.output
    assert json.loads(out.read_text())["scan"]["passed"] is False
    assert CliRunner().invoke(cli_mod.app, args + ["--allow-failed"]).exit_code == 0


@pytest.mark.parametrize("extra", [["--fail-on", ""], ["--fail-on", "verificado"], ["--require-attestation"]])
def test_cli_verify_rejects_unsafe_options(tmp_path, extra):
    r = CliRunner().invoke(
        cli_mod.app, ["verify", "--approvals", str(tmp_path), "--hosts", str(tmp_path / "h.yaml"), *extra]
    )
    assert r.exit_code == 3, r.output


def test_cli_verify_rechecks_attestation_instead_of_trusting_json(tmp_path, monkeypatch):
    appr = tmp_path / "web.json"
    forged = build_approval("web", "registry:5000/app:1.0", A, Scan("trivy", True), Attestation.VERIFIED)
    appr.write_text(json.dumps(approval_to_dict(forged)))
    hosts = tmp_path / "hosts.yaml"
    hosts.write_text("defaults: {project: demo}\nhosts:\n  - {name: vps1, host: a}\n")
    monkeypatch.setattr(cli_mod, "collect", lambda inv: collect(inv, lambda c, _: COLLECT_OK))
    monkeypatch.setattr(cli_mod, "check_attestation", lambda *a, **k: Attestation.FAILED)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    r = CliRunner().invoke(
        cli_mod.app,
        [
            "verify",
            "--approvals",
            str(appr),
            "--hosts",
            str(hosts),
            "--out",
            str(tmp_path / "o"),
            "--require-attestation",
            "--attestation-repo",
            "o/r",
        ],
    )
    assert r.exit_code == 11, r.output
    assert "atestado" in (tmp_path / "o" / "report.md").read_text(encoding="utf-8")


def test_cli_approve_rejects_bad_digest():
    r = CliRunner().invoke(cli_mod.app, ["approve", "--service", "w", "--image", "a:1", "--digest", "latest"])
    assert r.exit_code == 3
