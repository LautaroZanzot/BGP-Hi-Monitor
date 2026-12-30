from dataclasses import dataclass
import ipaddress
from pathlib import Path
from typing import Any
import yaml


@dataclass(frozen=True)
class PrefixRule:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    allowed_asns: set[int]
    allow_more_specifics: bool = False

    @property
    def cidr(self) -> str:
        return str(self.network)


@dataclass(frozen=True)
class MonitorConfig:
    interval_seconds: int
    timeout_seconds: int
    prefixes: list[PrefixRule]


def load_config(path: str | Path) -> MonitorConfig:
    with open(path, "r", encoding="utf-8") as f:
        raw: dict[str, Any] = yaml.safe_load(f) or {}

    monitor_raw = raw.get("monitor", {})
    interval_seconds = int(monitor_raw.get("interval_seconds", 300))
    timeout_seconds = int(monitor_raw.get("timeout_seconds", 15))

    rules: list[PrefixRule] = []
    for item in raw.get("prefixes", []):
        raw_prefix = str(item["prefix"]).strip()
        network = ipaddress.ip_network(raw_prefix, strict=False)
        allowed_asns = {int(asn) for asn in item.get("allowed_asns", [])}
        allow_more_specifics = bool(item.get("allow_more_specifics", False))
        rules.append(
            PrefixRule(
                network=network,
                allowed_asns=allowed_asns,
                allow_more_specifics=allow_more_specifics,
            )
        )

    return MonitorConfig(
        interval_seconds=interval_seconds,
        timeout_seconds=timeout_seconds,
        prefixes=rules,
    )