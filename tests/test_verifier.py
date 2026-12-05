from deploy_receipt.models import (
    Approval,
    Attestation,
    HostObservation,
    Policy,
    RunningContainer,
    Scan,
    Status,
)
from deploy_receipt.verifier import verify

A = "sha256:" + "a" * 64
B = "sha256:" + "b" * 64
OK_SCAN = Scan(tool="trivy", passed=True)


def approval(digest=A, scan=OK_SCAN, attestation=Attestation.VERIFIED, service="web"):
    return Approval(
        service=service,
        image_ref="registry:5000/app:1.0",
        digest=digest,
        scan=scan,
        attestation=attestation,
    )


def container(digests=(f"registry:5000/app@{A}",), service="web"):
    return RunningContainer(
        service=service,
        container=f"demo-{service}-1",
        image_ref="registry:5000/app:1.0",
        image_id="sha256:" + "c" * 64,
        repo_digests=tuple(digests),
    )


def host(name="vps1", *containers, reachable=True, error=None):
    return HostObservation(host=name, reachable=reachable, containers=tuple(containers), error=error)


def only(findings):
    assert len(findings) == 1, findings
    return findings[0]


def test_same_digest_with_evidence_is_verified():
    f = only(verify([approval()], [host("vps1", container())], Policy(require_attestation=True)))
    assert f.status is Status.VERIFIED
    assert f.running_digest == A
    assert f.missing_evidence == ()


def test_same_tag_different_digest_is_divergent():
    f = only(verify([approval()], [host("vps3", container((f"registry:5000/app@{B}",)))], Policy()))
    assert f.status is Status.DIVERGENT
    assert f.approved_digest == A
    assert f.running_digest == B
    assert f.host == "vps3"


def test_local_build_without_repo_digest_has_no_evidence():
    f = only(verify([approval()], [host("vps2", container(()))], Policy()))
    assert f.status is Status.NO_EVIDENCE
    assert "registry_digest" in f.missing_evidence


def test_service_without_approval_has_no_evidence():
    findings = verify([approval(service="web")], [host("vps1", container(service="worker"))], Policy())
    by_service = {f.service: f for f in findings}
    assert by_service["worker"].status is Status.NO_EVIDENCE
    assert by_service["worker"].missing_evidence == ("approval",)
    # e o serviço aprovado que não está rodando também aparece
    assert by_service["web"].missing_evidence == ("running_service",)


def test_approved_service_not_running_is_reported():
    approvals = [approval(service="web"), approval(service="api", digest=B)]
    findings = verify(approvals, [host("vps1", container())], Policy())
    by_service = {f.service: f for f in findings}
    assert by_service["web"].status is Status.VERIFIED
    assert by_service["api"].status is Status.NO_EVIDENCE
    assert by_service["api"].missing_evidence == ("running_service",)


def test_expected_services_limit_what_each_host_must_run():
    approvals = [approval(service="web"), approval(service="api", digest=B)]
    obs = HostObservation(host="vps1", reachable=True, containers=(container(),), expected_services=("web",))
    assert [f.status for f in verify(approvals, [obs], Policy())] == [Status.VERIFIED]


def test_any_bad_approval_of_same_digest_blocks_verification():
    good = approval()
    bad = approval(scan=Scan("trivy", passed=False))
    for order in ([good, bad], [bad, good]):
        f = only(verify(order, [host("vps1", container())], Policy()))
        assert f.status is Status.NO_EVIDENCE
        assert f.missing_evidence == ("scan",)


def test_unreachable_host_is_never_verified():
    f = only(verify([approval()], [host("vps9", reachable=False, error="timeout")], Policy()))
    assert f.status is Status.NO_EVIDENCE
    assert f.missing_evidence == ("host_collection",)
    assert "timeout" in f.detail


def test_reachable_host_with_no_containers_is_not_verified():
    f = only(verify([approval()], [host("vps1")], Policy()))
    assert f.status is Status.NO_EVIDENCE
    assert f.missing_evidence == ("running_containers",)


def test_multiple_repo_digests_match_if_any_equals_approved():
    c = container((f"mirror/app@{B}", f"registry:5000/app@{A}"))
    f = only(verify([approval()], [host("vps1", c)], Policy()))
    assert f.status is Status.VERIFIED
    assert f.running_digest == A


def test_malformed_repo_digests_are_ignored():
    f = only(verify([approval()], [host("vps1", container(("garbage", "app@sha256:xyz")))], Policy()))
    assert f.status is Status.NO_EVIDENCE
    assert "registry_digest" in f.missing_evidence


def test_matching_digest_but_failed_scan_has_no_evidence():
    f = only(verify([approval(scan=Scan("trivy", passed=False))], [host("vps1", container())], Policy()))
    assert f.status is Status.NO_EVIDENCE
    assert f.missing_evidence == ("scan",)


def test_matching_digest_but_missing_scan_has_no_evidence():
    f = only(verify([approval(scan=None)], [host("vps1", container())], Policy()))
    assert f.status is Status.NO_EVIDENCE
    assert f.missing_evidence == ("scan",)


def test_scan_not_required_by_policy():
    f = only(verify([approval(scan=None)], [host("vps1", container())], Policy(require_scan=False)))
    assert f.status is Status.VERIFIED


def test_attestation_required_but_missing():
    a = approval(attestation=Attestation.MISSING)
    f = only(verify([a], [host("vps1", container())], Policy(require_attestation=True)))
    assert f.status is Status.NO_EVIDENCE
    assert f.missing_evidence == ("attestation",)


def test_attestation_failed_is_reported_even_if_not_required():
    a = approval(attestation=Attestation.FAILED)
    f = only(verify([a], [host("vps1", container())], Policy(require_attestation=False)))
    assert f.status is Status.NO_EVIDENCE
    assert f.missing_evidence == ("attestation",)


def test_attestation_not_required_and_missing_is_ok():
    a = approval(attestation=Attestation.MISSING)
    f = only(verify([a], [host("vps1", container())], Policy(require_attestation=False)))
    assert f.status is Status.VERIFIED


def test_any_of_several_approvals_for_service_can_match():
    approvals = [approval(digest=A), approval(digest=B)]
    f = only(verify(approvals, [host("vps3", container((f"registry:5000/app@{B}",)))], Policy()))
    assert f.status is Status.VERIFIED
    assert f.approved_digest == B


def test_demo_scenario():
    hosts = [
        host("vps1", container()),
        host("vps2", container()),
        host("vps3", container((f"registry:5000/app@{B}",))),
    ]
    statuses = {f.host: f.status for f in verify([approval()], hosts, Policy(require_attestation=True))}
    assert statuses == {"vps1": Status.VERIFIED, "vps2": Status.VERIFIED, "vps3": Status.DIVERGENT}


def test_output_order_is_deterministic():
    hosts = [host("b", container()), host("a", container())]
    assert [f.host for f in verify([approval()], hosts, Policy())] == ["a", "b"]
