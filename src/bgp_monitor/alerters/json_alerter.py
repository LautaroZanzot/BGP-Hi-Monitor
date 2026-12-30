from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
from bgp_monitor.detector.rules import EvaluationResult
from bgp_monitor.storage.state import AlertDecision


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class JsonAlertEvent:
    timestamp: str
    fingerprint: str
    is_new: bool
    cidr: str
    prefix_status: str
    announced: bool
    allowed_asns: list[int]
    observed_asns: list[int]
    code: str
    severity: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "fingerprint": self.fingerprint,
            "is_new": self.is_new,
            "cidr": self.cidr,
            "prefix_status": self.prefix_status,
            "announced": self.announced,
            "allowed_asns": self.allowed_asns,
            "observed_asns": self.observed_asns,
            "finding": {
                "code": self.code,
                "severity": self.severity,
                "message": self.message,
            },
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


class JsonFileAlerter:
    def __init__(self, output_path: str | Path = "data/alerts.jsonl") -> None:
        self.output_path = Path(output_path)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

    def build_event(self, result: EvaluationResult, decision: AlertDecision) -> JsonAlertEvent:
        return JsonAlertEvent(
            timestamp=_utc_now_iso(),
            fingerprint=decision.fingerprint,
            is_new=decision.is_new,
            cidr=result.cidr,
            prefix_status=result.status,
            announced=result.announced,
            allowed_asns=result.allowed_asns,
            observed_asns=result.observed_asns,
            code=decision.finding.code,
            severity=decision.finding.severity,
            message=decision.finding.message,
        )

    def emit(self, result: EvaluationResult, decision: AlertDecision) -> JsonAlertEvent:
        event = self.build_event(result, decision)
        with open(self.output_path, "a", encoding="utf-8") as f:
            f.write(event.to_json() + "\n")
        return event