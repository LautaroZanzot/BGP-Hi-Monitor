import argparse
import requests
from bgp_monitor.alerters.json_alerter import JsonFileAlerter
from bgp_monitor.collectors.routing import RipestatCollector
from bgp_monitor.config import load_config
from bgp_monitor.detector.rules import evaluate_prefix
from bgp_monitor.storage.state import StateStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BGP Hijack Monitor CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Ejecuta un chequeo sobre los prefijos configurados")
    check_parser.add_argument(
        "-c",
        "--config",
        default="config/config.example.yaml",
        help="Ruta al archivo YAML de configuración",
    )
    check_parser.add_argument(
        "--db",
        default="data/bgp_monitor.db",
        help="Ruta al archivo SQLite de estado",
    )
    check_parser.add_argument(
        "--alerts-file",
        default="data/alerts.jsonl",
        help="Ruta al archivo JSONL de salida para alertas emitidas",
    )
    check_parser.add_argument(
        "--cooldown-minutes",
        type=int,
        default=60,
        help="Minutos de enfriamiento para deduplicar alertas repetidas",
    )
    check_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Ejecuta sin escribir alertas ni actualizar notificaciones",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        cfg = load_config(args.config)
        collector = RipestatCollector(timeout=cfg.timeout_seconds)
        store = StateStore(db_path=args.db, cooldown_minutes=args.cooldown_minutes)
        alerter = JsonFileAlerter(output_path=args.alerts_file)

        if not cfg.prefixes:
            print("No hay prefijos configurados.")
            return 1

        for rule in cfg.prefixes:
            try:
                snapshot = collector.collect(rule.network)
            except requests.RequestException as exc:
                print(f"[ERROR] Consultando RIPEstat para {rule.cidr}: {exc}")
                continue

            result = evaluate_prefix(rule, snapshot)
            decisions = store.record_evaluation(result)

            print(f"=== {result.cidr} | Estado: {result.status} ===")
            print(f"  Anunciado: {result.announced}")
            print(f"  ASN permitidos: {result.allowed_asns}")
            print(f"  ASN observados: {result.observed_asns}")

            to_mark: list[str] = []
            for d in decisions:
                tag = "NOTIFY" if d.should_notify else "SUPPRESSED"
                new_label = "NEW" if d.is_new else "REPEAT"
                print(f"  [{d.finding.severity}][{tag}/{new_label}] ({d.finding.code}) {d.finding.message}")

                if d.should_notify and not args.dry_run:
                    alerter.emit(result, d)
                    to_mark.append(d.fingerprint)

            if to_mark:
                store.mark_notified(to_mark)

            missing_asns = sorted(set(result.allowed_asns) - set(result.observed_asns))
            if missing_asns:
                print(f"  [INFO] ASN permitidos sin anunciar actualmente: {missing_asns}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())