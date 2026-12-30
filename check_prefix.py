import ipaddress
import sys
from typing import Any
import requests
import yaml

RIPESTAT_OVERVIEW_URL = "https://stat.ripe.net/data/prefix-overview/data.json"
RIPESTAT_BGP_STATE_URL = "https://stat.ripe.net/data/bgp-state/data.json"


def load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def fetch_prefix_overview(prefix: str, timeout: int = 15) -> dict[str, Any]:
    resp = requests.get(
        RIPESTAT_OVERVIEW_URL,
        params={"resource": prefix, "sourceapp": "bgp-hijack-monitor-step1"},
        timeout=timeout,
    )
    resp.raise_for_status()
    return resp.json().get("data", {})


def fetch_bgp_origin_asns(prefix: str, timeout: int = 15) -> set[int]:
    resp = requests.get(
        RIPESTAT_BGP_STATE_URL,
        params={"resource": prefix, "sourceapp": "bgp-hijack-monitor-step1"},
        timeout=timeout,
    )
    resp.raise_for_status()
    data = resp.json().get("data", {})
    asns: set[int] = set()

    for entry in data.get("bgp_state", []):
        path = entry.get("path", [])
        if path:
            # En BGP, el último ASN del path suele ser el origin ASN
            origin = path[-1]
            if isinstance(origin, int):
                asns.add(origin)
    return asns


def validate_prefix_format(prefix: str) -> bool:
    try:
        ipaddress.ip_network(prefix, strict=False)
        return True
    except ValueError:
        return False


def main() -> int:
    config_path = sys.argv[1] if len(sys.argv) > 1 else "config/config.example.yaml"
    cfg = load_config(config_path)
    timeout = cfg.get("monitor", {}).get("timeout_seconds", 15)
    targets = cfg.get("prefixes", [])

    if not targets:
        print("No hay prefijos configurados.")
        return 1

    for item in targets:
        prefix = str(item["prefix"]).strip()
        allowed_asns = {int(asn) for asn in item.get("allowed_asns", [])}

        if not validate_prefix_format(prefix):
            print(f"[ERROR] Prefijo inválido: {prefix}")
            continue

        try:
            overview = fetch_prefix_overview(prefix, timeout=timeout)
            observed_asns = fetch_bgp_origin_asns(prefix, timeout=timeout)
        except requests.RequestException as exc:
            print(f"[ERROR] Consultando RIPEstat para {prefix}: {exc}")
            continue

        announced = overview.get("announced", False)
        unexpected_asns = sorted(observed_asns - allowed_asns)
        missing_asns = sorted(allowed_asns - observed_asns)

        status = "OK"
        if not announced:
            status = "UNANNOUNCED"
        elif unexpected_asns:
            status = "ALERT_UNEXPECTED_ORIGIN"

        print(f"=== {prefix} | Estado: {status} ===")
        print(f"  Anunciado: {announced}")
        print(f"  ASN permitidos: {sorted(allowed_asns)}")
        print(f"  ASN observados: {sorted(observed_asns)}")
        if unexpected_asns:
            print(f"  [!] ASN NO AUTORIZADOS: {unexpected_asns}")
        if missing_asns:
            print(f"  [i] ASN permitidos sin anunciar actualmente: {missing_asns}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())