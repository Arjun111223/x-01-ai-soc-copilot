"""Detection rules + UEBA baselining + correlation into incidents."""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

import numpy as np

from logs import GEO, Event

SUSPICIOUS_PROCS = {
    "mimikatz.exe": ("T1003", "critical", "credential dumping tool"),
    "lsass_dump.exe": ("T1003", "critical", "LSASS memory dump"),
    "nltest.exe": ("T1482", "medium", "domain trust discovery"),
    "whoami.exe": ("T1033", "low", "user discovery"),
    "net.exe": ("T1087", "low", "account discovery"),
    "psexec.exe": ("T1569", "high", "remote service execution"),
    "certutil.exe": ("T1105", "high", "living-off-the-land download"),
}
ENCODED_PS = re.compile(r"powershell.*-e(nc|ncoded)?\b", re.I)


@dataclass
class Detection:
    rule_id: str
    technique: str
    tactic: str
    severity: str
    ts: float
    user: str
    host: str
    description: str
    evidence: list[str] = field(default_factory=list)
    score: float = 0.0


SEV_SCORE = {"low": 10, "medium": 30, "high": 60, "critical": 90}


def haversine(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    h = (math.sin((lat2 - lat1) / 2) ** 2
         + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2)
    return 6371.0 * 2 * math.asin(math.sqrt(h))


# --------------------------------------------------------------------------- #
class UEBA:
    """Per-user behavioural baseline learned from the first N days."""

    def __init__(self, events: list[Event], baseline_days: int = 3):
        cut = baseline_days * 86400
        self.hosts: dict[str, set] = defaultdict(set)
        self.cities: dict[str, set] = defaultdict(set)
        self.hours: dict[str, list] = defaultdict(list)
        self.bytes: dict[str, list] = defaultdict(list)
        self.procs: dict[str, set] = defaultdict(set)
        self._baseline_auth: dict[str, list] = defaultdict(list)
        for e in events:
            if e.ts >= cut:
                break
            self.hosts[e.user].add(e.host)
            if e.source == "auth" and e.outcome == "success":
                self._baseline_auth[e.user].append((e.ts, e.host))
            self.cities[e.user].add(e.city)
            self.hours[e.user].append((e.ts % 86400) / 3600)
            if e.bytes_out:
                self.bytes[e.user].append(e.bytes_out)
            if e.source == "process":
                self.procs[e.user].add(e.detail)

    def hour_zscore(self, user: str, ts: float) -> float:
        h = self.hours.get(user)
        if not h or len(h) < 5:
            return 0.0
        hr = (ts % 86400) / 3600
        return abs(hr - float(np.mean(h))) / (float(np.std(h)) + 1e-6)

    def bytes_zscore(self, user: str, b: float) -> float:
        arr = self.bytes.get(user)
        if not arr or len(arr) < 5:
            return 0.0
        lg = np.log1p(arr)
        return (math.log1p(b) - float(lg.mean())) / (float(lg.std()) + 1e-6)

    def is_new_host(self, user: str, host: str) -> bool:
        return bool(self.hosts.get(user)) and host not in self.hosts[user]

    def baseline_peak_hosts(self, user: str, window: float = 1800) -> int:
        """Most distinct hosts this identity touched in any `window` during
        baseline, measured with the *same* sliding window the detection uses.

        Comparing like with like is what makes this work. "New host" is a weak
        signal once a user has been seen on most of the estate (priya covers 29
        of 39 hosts in three days), but her busiest 30 minutes ever touched 3
        hosts -- so 8 in 30 minutes is unambiguous.
        """
        evs = sorted(self._baseline_auth.get(user, []))
        best = 0
        for i, (ts, _) in enumerate(evs):
            hosts = {h for t, h in evs[i:] if t - ts <= window}
            best = max(best, len(hosts))
        return best


# --------------------------------------------------------------------------- #
def detect(events: list[Event], ueba: UEBA) -> list[Detection]:
    dets: list[Detection] = []
    by_user = defaultdict(list)
    for e in events:
        by_user[e.user].append(e)

    # --- R001 brute force: N failures then a success in a short window ----- #
    for user, evs in by_user.items():
        fails = [e for e in evs if e.source == "auth" and e.outcome == "failure"]
        for i in range(len(fails)):
            window = [f for f in fails if 0 <= f.ts - fails[i].ts <= 900]
            if len(window) >= 20:
                succ = [e for e in evs if e.source == "auth"
                        and e.outcome == "success"
                        and 0 <= e.ts - window[-1].ts <= 600
                        and e.src_ip == window[-1].src_ip]
                sev = "critical" if succ else "high"
                dets.append(Detection(
                    "R001", "T1110", "Credential Access", sev, fails[i].ts,
                    user, fails[i].host,
                    f"{len(window)} failed logons in 15 min from "
                    f"{fails[i].src_ip}"
                    + (" FOLLOWED BY A SUCCESSFUL LOGON" if succ else ""),
                    [f"src_ip={fails[i].src_ip}", f"city={fails[i].city}",
                     f"failures={len(window)}"]))
                break

    # --- R002 impossible travel -------------------------------------------- #
    for user, evs in by_user.items():
        auth = sorted([e for e in evs if e.source == "auth"
                       and e.outcome == "success"], key=lambda e: e.ts)
        for a, b in zip(auth, auth[1:]):
            if a.city == b.city:
                continue
            km = haversine(GEO[a.city], GEO[b.city])
            hrs = max(1e-3, (b.ts - a.ts) / 3600)
            # A 1000 km floor is required: Pune->Bengaluru 30 minutes apart
            # exceeds 900 km/h but is an ordinary VPN hop, and firing on it
            # buries the real Moscow->Pune case in noise.
            if km >= 1000 and km / hrs > 900:
                dets.append(Detection(
                    "R002", "T1078", "Initial Access", "high", b.ts, user, b.host,
                    f"impossible travel {a.city} -> {b.city}: "
                    f"{km:.0f} km in {hrs:.2f} h ({km/hrs:.0f} km/h)",
                    [f"from={a.src_ip}", f"to={b.src_ip}"]))

    # --- R003 suspicious process execution --------------------------------- #
    for e in events:
        if e.source != "process":
            continue
        name = e.detail.split()[0].lower()
        if name in SUSPICIOUS_PROCS:
            tech, sev, why = SUSPICIOUS_PROCS[name]
            dets.append(Detection("R003", tech, "Credential Access/Discovery",
                                  sev, e.ts, e.user, e.host,
                                  f"{why}: {e.detail}", [f"process={e.detail}"]))
        elif ENCODED_PS.search(e.detail):
            dets.append(Detection("R003", "T1059.001", "Execution", "high",
                                  e.ts, e.user, e.host,
                                  f"base64-encoded PowerShell: {e.detail}",
                                  [f"process={e.detail}"]))

    # --- R004 lateral movement: one account, many hosts, short window ------ #
    for user, evs in by_user.items():
        if user.startswith("svc_"):
            continue
        auth = sorted([e for e in evs if e.source == "auth"
                       and e.outcome == "success"], key=lambda e: e.ts)
        peak = ueba.baseline_peak_hosts(user, window=1800)
        for i, a in enumerate(auth):
            win = [b for b in auth[i:] if b.ts - a.ts <= 1800]
            hosts = {b.host for b in win}
            new = {h for h in hosts if ueba.is_new_host(user, h)}
            if len(hosts) >= 6 and len(hosts) >= peak + 3:
                dets.append(Detection(
                    "R004", "T1021", "Lateral Movement", "critical", a.ts,
                    user, "multiple",
                    f"{len(hosts)} distinct hosts in 30 min ({len(new)} never "
                    f"seen in baseline); this account's busiest 30 min during "
                    f"baseline touched {peak}",
                    [f"hosts={sorted(hosts)}", f"baseline_peak={peak}"]))
                break

    # --- R005 C2 beaconing: low variance in inter-arrival times ------------ #
    conns = defaultdict(list)
    for e in events:
        if e.source == "network" and e.dest_ip:
            conns[(e.user, e.dest_ip)].append(e)
    for (user, dst), evs in conns.items():
        if len(evs) < 20:
            continue
        ts = np.array(sorted(e.ts for e in evs))
        gaps = np.diff(ts)
        # Sliding window: an attacker who beacons for hours and then bursts
        # data out would raise the global CV above threshold and escape a
        # naive whole-series test. Score the most regular window instead.
        W = 20
        best_cv, best_slice = 1e9, None
        for st in range(0, len(gaps) - W + 1):
            w = gaps[st:st + W]
            cv_w = float(w.std() / (w.mean() + 1e-9))
            if cv_w < best_cv:
                best_cv, best_slice = cv_w, w
        if best_slice is None:
            best_cv, best_slice = float(gaps.std() / (gaps.mean() + 1e-9)), gaps
        cv, gaps = best_cv, best_slice
        if cv < 0.12:
            dets.append(Detection(
                "R005", "T1071", "Command and Control", "critical",
                float(ts[0]), user, evs[0].host,
                f"{len(evs)} connections to {dst} at a fixed "
                f"{gaps.mean():.0f}s interval (jitter CV={cv:.3f}) - "
                "machine-generated beacon",
                [f"dest_ip={dst}", f"interval={gaps.mean():.0f}s"]))

    # --- R006 exfiltration: volume far above the user's own baseline ------- #
    totals = defaultdict(float)
    for e in events:
        if e.source == "network" and e.bytes_out:
            totals[(e.user, e.dest_ip, int(e.ts // 3600))] += e.bytes_out
    for (user, dst, hr), vol in totals.items():
        z = ueba.bytes_zscore(user, vol)
        if z > 4.0 and vol > 5e6:
            dets.append(Detection(
                "R006", "T1048", "Exfiltration", "critical", hr * 3600.0,
                user, dst,
                f"{vol/1e6:.1f} MB to {dst} in one hour "
                f"({z:.1f} sigma above this user's baseline)",
                [f"bytes={vol:.0f}", f"zscore={z:.1f}"]))

    # --- R007 privilege escalation in the cloud control plane -------------- #
    for e in events:
        if e.source == "cloud" and e.event_type in ("CreateUser",
                                                    "AttachUserPolicy",
                                                    "CreateAccessKey"):
            sev = "critical" if "Administrator" in e.detail else "high"
            dets.append(Detection(
                "R007", "T1098", "Privilege Escalation", sev, e.ts, e.user,
                "aws", f"{e.event_type}: {e.detail}",
                [f"api={e.event_type}"]))

    # --- R008 off-hours activity (UEBA, low signal on its own) ------------- #
    for e in events:
        if e.source == "auth" and e.outcome == "success" \
                and not e.user.startswith("svc_"):
            z = ueba.hour_zscore(e.user, e.ts)
            if z > 3.0:
                dets.append(Detection(
                    "R008", "T1078", "Defense Evasion", "low", e.ts, e.user,
                    e.host,
                    f"logon at {(e.ts%86400)/3600:04.1f}h, {z:.1f} sigma "
                    "from this user's normal hours", [f"zscore={z:.1f}"]))

    for d in dets:
        d.score = SEV_SCORE[d.severity]
    return sorted(dets, key=lambda d: d.ts)


# --------------------------------------------------------------------------- #
@dataclass
class Incident:
    incident_id: str
    user: str
    start: float
    end: float
    detections: list[Detection]

    @property
    def techniques(self) -> list[str]:
        seen, out = set(), []
        for d in self.detections:
            if d.technique not in seen:
                seen.add(d.technique)
                out.append(d.technique)
        return out

    @property
    def tactics(self) -> list[str]:
        return sorted({d.tactic for d in self.detections})

    @property
    def risk(self) -> float:
        """Risk grows super-linearly with the number of distinct kill-chain
        stages: six correlated low alerts matter far more than six copies of
        the same one."""
        base = sum(d.score for d in self.detections)
        breadth = len(self.techniques)
        raw = (base / (1 + 0.35 * len(self.detections))) * (1 + 0.28 * (breadth - 1))
        # A single technique firing repeatedly is a noisy rule, not an
        # intrusion: cap it so it can never outrank a real multi-stage chain.
        cap = {1: 40.0, 2: 65.0, 3: 85.0}.get(breadth, 100.0)
        return round(min(cap, raw), 1)


def correlate(dets: list[Detection], gap: float = 12 * 3600) -> list[Incident]:
    """Group detections for the same identity into incidents when they occur
    within `gap` of one another -- the kill chain, not isolated alerts."""
    by_user = defaultdict(list)
    for d in dets:
        by_user[d.user].append(d)
    incidents = []
    n = 0
    for user, ds in by_user.items():
        ds.sort(key=lambda d: d.ts)
        cur = [ds[0]]
        for d in ds[1:]:
            if d.ts - cur[-1].ts <= gap:
                cur.append(d)
            else:
                n += 1
                incidents.append(Incident(f"INC-{n:03d}", user, cur[0].ts,
                                          cur[-1].ts, cur))
                cur = [d]
        n += 1
        incidents.append(Incident(f"INC-{n:03d}", user, cur[0].ts, cur[-1].ts, cur))
    return sorted(incidents, key=lambda i: -i.risk)
