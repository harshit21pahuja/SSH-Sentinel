"""Offline detection logic and boundary regression tests for SSH-SENTINEL-001..004."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = REPO_ROOT / "detections"
SYNTHETIC_LOG = REPO_ROOT / "datasets" / "synthetic_ssh_auth_samples.txt"

SSH_RE = re.compile(
    r"sshd\[\d+\]:\s+(?:message repeated (?P<repeat_count>\d+) times:\s*\[\s*)?"
    r"(?P<action>Accepted|Failed) password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<src_ip>\S+) port (?P<src_port>\d+)"
)


def parse_ssh_log_lines(lines: list[str], base_year: int = 2026) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    for line in lines:
        m = SSH_RE.search(line)
        if not m:
            continue
        ts_str = " ".join(line.split()[:3])
        dt = datetime.strptime(f"{base_year} {ts_str}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        repeat = int(m.group("repeat_count")) if m.group("repeat_count") else 1
        action = m.group("action")
        events.append(
            {
                "time": dt,
                "action": action,
                "username": m.group("username"),
                "src_ip": m.group("src_ip"),
                "failure_weight": repeat if action == "Failed" else 0,
            }
        )
    return events


def eval_rule_001(events: list[dict[str, object]]) -> list[dict[str, object]]:
    buckets: dict[tuple[datetime, str, str], int] = {}
    for e in events:
        if e["action"] != "Failed":
            continue
        t: datetime = e["time"]  # type: ignore[assignment]
        win = t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
        key = (win, str(e["src_ip"]), str(e["username"]))
        buckets[key] = buckets.get(key, 0) + int(e["failure_weight"])  # type: ignore[arg-type]
    return [
        {"rule_id": "SSH-SENTINEL-001", "src_ip": ip, "username": u, "failed_attempts": cnt}
        for (_, ip, u), cnt in buckets.items()
        if cnt >= 5
    ]


def eval_rule_002(events: list[dict[str, object]]) -> list[dict[str, object]]:
    per_user: dict[tuple[datetime, str], dict[str, int]] = {}
    for e in events:
        if e["action"] != "Failed":
            continue
        t: datetime = e["time"]  # type: ignore[assignment]
        win = t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
        key = (win, str(e["src_ip"]))
        users = per_user.setdefault(key, {})
        u = str(e["username"])
        users[u] = users.get(u, 0) + int(e["failure_weight"])  # type: ignore[arg-type]
    matches = []
    for (_, ip), users in per_user.items():
        if len(users) >= 5 and max(users.values()) <= 3:
            matches.append(
                {"rule_id": "SSH-SENTINEL-002", "src_ip": ip, "targeted_users": len(users), "failed_attempts": sum(users.values())}
            )
    return matches


def eval_rule_003(events: list[dict[str, object]]) -> list[dict[str, object]]:
    ordered = sorted(events, key=lambda item: item["time"])  # type: ignore[arg-type,return-value]
    prior: dict[tuple[str, str], list[tuple[datetime, int]]] = {}
    matches = []
    for e in ordered:
        key = (str(e["src_ip"]), str(e["username"]))
        t: datetime = e["time"]  # type: ignore[assignment]
        if e["action"] == "Failed":
            prior.setdefault(key, []).append((t, int(e["failure_weight"])))  # type: ignore[arg-type]
        elif e["action"] == "Accepted":
            window_failures = sum(w for ft, w in prior.get(key, []) if t - ft <= timedelta(minutes=5))
            if window_failures >= 5:
                matches.append({"rule_id": "SSH-SENTINEL-003", "src_ip": key[0], "username": key[1], "prior_failures": window_failures})
            prior[key] = []  # Reset failure counter after Accepted login
    return matches


def eval_rule_004(events: list[dict[str, object]]) -> list[dict[str, object]]:
    grouped: dict[tuple[datetime, str, str], dict[datetime, list[tuple[datetime, int]]]] = {}
    for e in events:
        if e["action"] != "Failed":
            continue
        t: datetime = e["time"]  # type: ignore[assignment]
        hour_win = t.replace(minute=0, second=0, microsecond=0)
        b5 = t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
        key = (hour_win, str(e["src_ip"]), str(e["username"]))
        grouped.setdefault(key, {}).setdefault(b5, []).append((t, int(e["failure_weight"])))  # type: ignore[arg-type]
    matches = []
    for (_, ip, u), buckets in grouped.items():
        all_pts = [pt for pts in buckets.values() for pt in pts]
        total = sum(w for _, w in all_pts)
        dur_min = round((max(t for t, _ in all_pts) - min(t for t, _ in all_pts)).total_seconds() / 60.0, 2)
        if total >= 8 and len(buckets) >= 3 and dur_min >= 15:
            matches.append({"rule_id": "SSH-SENTINEL-004", "src_ip": ip, "username": u, "failed_attempts": total, "active_intervals": len(buckets), "duration_minutes": dur_min})
    return matches


def test_spl_files_exist_and_preserve_thresholds() -> None:
    assert "failed_attempts >= 5" in (DETECTIONS_DIR / "01_ssh_bruteforce.spl").read_text(encoding="utf-8")
    assert "targeted_users >= 5 AND max_attempts_per_user <= 3" in (DETECTIONS_DIR / "02_ssh_password_spraying.spl").read_text(encoding="utf-8")
    assert "prior_failures >= 5" in (DETECTIONS_DIR / "03_ssh_success_after_failures.spl").read_text(encoding="utf-8")
    assert "failed_attempts >= 8 AND active_intervals >= 3 AND duration_minutes >= 15" in (DETECTIONS_DIR / "04_ssh_low_and_slow.spl").read_text(encoding="utf-8")


def test_synthetic_dataset_triggers_001_002_003_with_compressed_logs() -> None:
    events = parse_ssh_log_lines(SYNTHETIC_LOG.read_text(encoding="utf-8").splitlines())
    m1 = eval_rule_001(events)
    m2 = eval_rule_002(events)
    m3 = eval_rule_003(events)
    assert len(m1) == 1 and m1[0]["failed_attempts"] == 5
    assert len(m2) == 1 and m2[0]["targeted_users"] == 5
    assert len(m3) == 1 and m3[0]["prior_failures"] == 5


def test_detection_threshold_boundaries_and_false_positive_prevention() -> None:
    # Rule 001: 4 weighted failures does not trigger; 5 triggers
    lines_4 = [
        "Dec 19 15:40:01 h sshd[1]: Failed password for alice from 198.51.100.10 port 1000 ssh2",
        "Dec 19 15:40:05 h sshd[1]: message repeated 3 times: [ Failed password for alice from 198.51.100.10 port 1000 ssh2]",
    ]
    assert eval_rule_001(parse_ssh_log_lines(lines_4)) == []

    # Rule 002: 5 users but one user has 4 attempts -> excluded (not spraying)
    spray_fp = [
        f"Dec 19 15:45:0{i} h sshd[2]: Failed password for u{i} from 192.0.2.50 port 200{i} ssh2"
        for i in range(1, 5)
    ] + [
        "Dec 19 15:45:10 h sshd[2]: message repeated 4 times: [ Failed password for u5 from 192.0.2.50 port 2005 ssh2]"
    ]
    assert eval_rule_002(parse_ssh_log_lines(spray_fp)) == []

    # Rule 003: second Accepted login without 5 new failures does not duplicate match
    corr_lines = [
        "Dec 19 15:40:01 h sshd[3]: message repeated 5 times: [ Failed password for bob from 198.51.100.20 port 3000 ssh2]",
        "Dec 19 15:40:10 h sshd[3]: Accepted password for bob from 198.51.100.20 port 3000 ssh2",
        "Dec 19 15:41:10 h sshd[4]: Accepted password for bob from 198.51.100.20 port 3001 ssh2",
    ]
    assert len(eval_rule_003(parse_ssh_log_lines(corr_lines))) == 1

    # Rule 004: short burst (<15m) excluded; >=15m across >=3 intervals with >=8 weighted failures triggers
    short_burst = [
        "Dec 19 16:00:00 h sshd[5]: message repeated 4 times: [ Failed password for carol from 192.0.2.99 port 4000 ssh2]",
        "Dec 19 16:05:00 h sshd[5]: message repeated 2 times: [ Failed password for carol from 192.0.2.99 port 4001 ssh2]",
        "Dec 19 16:10:00 h sshd[5]: message repeated 2 times: [ Failed password for carol from 192.0.2.99 port 4002 ssh2]",
    ]
    assert eval_rule_004(parse_ssh_log_lines(short_burst)) == []

    low_and_slow = [
        "Dec 19 16:00:00 h sshd[5]: message repeated 3 times: [ Failed password for carol from 192.0.2.99 port 4000 ssh2]",
        "Dec 19 16:10:00 h sshd[5]: message repeated 3 times: [ Failed password for carol from 192.0.2.99 port 4001 ssh2]",
        "Dec 19 16:20:00 h sshd[5]: message repeated 2 times: [ Failed password for carol from 192.0.2.99 port 4002 ssh2]",
    ]
    m4 = eval_rule_004(parse_ssh_log_lines(low_and_slow))
    assert len(m4) == 1 and m4[0]["failed_attempts"] == 8 and m4[0]["duration_minutes"] == 20.0
