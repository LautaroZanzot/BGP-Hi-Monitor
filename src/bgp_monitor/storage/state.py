from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Iterable
from bgp_monitor.detector.rules import EvaluationResult, Finding


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def build_fingerprint(cidr: str, finding: Finding) -> str:
    payload = f"{cidr}|{finding.code}|{finding.severity}|{finding.message}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AlertDecision:
    fingerprint: str
    finding: Finding
    should_notify: bool
    is_new: bool


class StateStore:
    def __init__(self, db_path: str | Path = "data/bgp_monitor.db", cooldown_minutes: int = 60) -> None:
        self.db_path = Path(db_path)
        self.cooldown_minutes = cooldown_minutes
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS prefix_state (
                    cidr TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    announced INTEGER NOT NULL,
                    observed_asns_json TEXT NOT NULL,
                    last_checked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    fingerprint TEXT PRIMARY KEY,
                    cidr TEXT NOT NULL,
                    code TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    last_notified_at TEXT
                );
                """
            )

    def record_evaluation(
        self,
        result: EvaluationResult,
        now: datetime | None = None,
    ) -> list[AlertDecision]:
        timestamp = (now or _utc_now()).astimezone(timezone.utc)
        iso_now = _iso(timestamp)
        cooldown_delta = timedelta(minutes=self.cooldown_minutes)
        decisions: list[AlertDecision] = []

        active_fingerprints: set[str] = set()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO prefix_state (cidr, status, announced, observed_asns_json, last_checked_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET
                    status = excluded.status,
                    announced = excluded.announced,
                    observed_asns_json = excluded.observed_asns_json,
                    last_checked_at = excluded.last_checked_at
                """,
                (
                    result.cidr,
                    result.status,
                    1 if result.announced else 0,
                    json.dumps(result.observed_asns),
                    iso_now,
                ),
            )

            for finding in result.findings:
                fp = build_fingerprint(result.cidr, finding)
                active_fingerprints.add(fp)

                row = conn.execute(
                    "SELECT first_seen_at, last_notified_at, status FROM alerts WHERE fingerprint = ?",
                    (fp,),
                ).fetchone()

                if row is None:
                    should_notify = True
                    is_new = True
                    conn.execute(
                        """
                        INSERT INTO alerts (
                            fingerprint, cidr, code, severity, message,
                            status, first_seen_at, last_seen_at, last_notified_at
                        )
                        VALUES (?, ?, ?, ?, ?, 'open', ?, ?, NULL)
                        """,
                        (
                            fp,
                            result.cidr,
                            finding.code,
                            finding.severity,
                            finding.message,
                            iso_now,
                            iso_now,
                        ),
                    )
                else:
                    is_new = False
                    last_notified = _parse_iso(row["last_notified_at"])
                    in_cooldown = (
                        last_notified is not None
                        and (timestamp - last_notified) < cooldown_delta
                    )
                    should_notify = not in_cooldown

                    conn.execute(
                        """
                        UPDATE alerts
                        SET status = 'open',
                            last_seen_at = ?
                        WHERE fingerprint = ?
                        """,
                        (iso_now, fp),
                    )

                decisions.append(
                    AlertDecision(
                        fingerprint=fp,
                        finding=finding,
                        should_notify=should_notify,
                        is_new=is_new,
                    )
                )

            # Cerrar alertas abiertas de este prefijo que ya no aparecen en esta corrida
            open_rows = conn.execute(
                "SELECT fingerprint FROM alerts WHERE cidr = ? AND status = 'open'",
                (result.cidr,),
            ).fetchall()

            for open_row in open_rows:
                existing_fp = open_row["fingerprint"]
                if existing_fp not in active_fingerprints:
                    conn.execute(
                        "UPDATE alerts SET status = 'resolved' WHERE fingerprint = ?",
                        (existing_fp,),
                    )

        return decisions

    def mark_notified(self, fingerprints: Iterable[str], notified_at: datetime | None = None) -> None:
        iso_notified = _iso((notified_at or _utc_now()).astimezone(timezone.utc))
        fps = list(fingerprints)
        if not fps:
            return
        with self._connect() as conn:
            conn.executemany(
                "UPDATE alerts SET last_notified_at = ? WHERE fingerprint = ?",
                [(iso_notified, fp) for fp in fps],
            )