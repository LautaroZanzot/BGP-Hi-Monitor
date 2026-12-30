from dataclasses import dataclass, field
from bgp_monitor.collectors.routing import RoutingSnapshot
from src.bgp_monitor.config import PrefixRule


@dataclass
class Finding:
    code: str
    severity: str
    message: str


@dataclass
class EvaluationResult:
    cidr: str
    announced: bool
    allowed_asns: list[int]
    observed_asns: list[int]
    findings: list[Finding] = field(default_factory=list)

    @property
    def status(self) -> str:
        if any(f.severity == "HIGH" for f in self.findings):
            return "ALERT_HIGH"
        if self.findings:
            return "ALERT_MEDIUM"
        if not self.announced:
            return "UNANNOUNCED"
        return "OK"


def evaluate_prefix(rule: PrefixRule, snapshot: RoutingSnapshot) -> EvaluationResult:
    findings: list[Finding] = []
    unexpected_asns = sorted(snapshot.observed_asns - rule.allowed_asns)

    if snapshot.announced and unexpected_asns:
        findings.append(
            Finding(
                code="UNEXPECTED_ORIGIN_ASN",
                severity="HIGH",
                message=f"ASN no autorizados originando {rule.cidr}: {unexpected_asns}",
            )
        )

    if not rule.allow_more_specifics and snapshot.more_specifics:
        for ms in snapshot.more_specifics:
            ms_unexpected = sorted(ms.origin_asns - rule.allowed_asns)
            severity = "HIGH" if ms_unexpected or not ms.origin_asns else "MEDIUM"
            findings.append(
                Finding(
                    code="UNEXPECTED_MORE_SPECIFIC",
                    severity=severity,
                    message=(
                        f"Subred más específica {ms.prefix} anunciada dentro de {rule.cidr} "
                        f"por ASNs {sorted(ms.origin_asns)}"
                    ),
                )
            )

    return EvaluationResult(
        cidr=rule.cidr,
        announced=snapshot.announced,
        allowed_asns=sorted(rule.allowed_asns),
        observed_asns=sorted(snapshot.observed_asns),
        findings=findings,
    )