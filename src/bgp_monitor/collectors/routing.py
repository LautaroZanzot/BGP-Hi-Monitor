from dataclasses import dataclass
import ipaddress
from typing import Any
import requests

RIPESTAT_OVERVIEW_URL = "https://stat.ripe.net/data/prefix-overview/data.json"
RIPESTAT_BGP_STATE_URL = "https://stat.ripe.net/data/bgp-state/data.json"
RIPESTAT_RELATED_PREFIXES_URL = "https://stat.ripe.net/data/related-prefixes/data.json"


@dataclass
class ObservedPrefix:
    prefix: str
    origin_asns: set[int]


@dataclass
class RoutingSnapshot:
    cidr: str
    announced: bool
    observed_asns: set[int]
    more_specifics: list[ObservedPrefix]


class RipestatCollector:
    def __init__(self, timeout: int = 15, sourceapp: str = "bgp-hijack-monitor-step2") -> None:
        self.timeout = timeout
        self.sourceapp = sourceapp

    def _get_json(self, url: str, resource: str) -> dict[str, Any]:
        resp = requests.get(
            url,
            params={"resource": resource, "sourceapp": self.sourceapp},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json().get("data", {})

    def fetch_origin_asns(self, resource: str) -> set[int]:
        data = self._get_json(RIPESTAT_BGP_STATE_URL, resource)
        asns: set[int] = set()
        for entry in data.get("bgp_state", []):
            path = entry.get("path", [])
            if path and isinstance(path[-1], int):
                asns.add(path[-1])
        return asns

    def fetch_more_specifics(self, parent_network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> list[ObservedPrefix]:
        data = self._get_json(RIPESTAT_RELATED_PREFIXES_URL, str(parent_network))
        results: list[ObservedPrefix] = []

        for entry in data.get("related_prefixes", []):
            rel_prefix = entry.get("prefix")
            if not rel_prefix:
                continue
            try:
                rel_net = ipaddress.ip_network(rel_prefix, strict=False)
            except ValueError:
                continue

            # Solo nos interesan redes estrictamente más específicas (menor tamaño / mayor prefijo)
            # y de la misma versión IP (IPv4 o IPv6)
            if (
                rel_net.version == parent_network.version
                and rel_net != parent_network
                and rel_net.subnet_of(parent_network)
            ):
                rel_asns: set[int] = set()
                for asn in entry.get("origin_asns", []) or []:
                    if isinstance(asn, int):
                        rel_asns.add(asn)
                if not rel_asns:
                    rel_asns = self.fetch_origin_asns(str(rel_net))
                results.append(ObservedPrefix(prefix=str(rel_net), origin_asns=rel_asns))

        return results

    def collect(self, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> RoutingSnapshot:
        cidr = str(network)
        overview = self._get_json(RIPESTAT_OVERVIEW_URL, cidr)
        announced = bool(overview.get("announced", False))
        observed_asns = self.fetch_origin_asns(cidr)
        more_specifics = self.fetch_more_specifics(network)

        return RoutingSnapshot(
            cidr=cidr,
            announced=announced,
            observed_asns=observed_asns,
            more_specifics=more_specifics,
        )