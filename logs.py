"""Multi-source security log generator: auth, process, network, cloud audit.

Produces a realistic 7-day corpus containing a complete intrusion chain plus
benign noise that superficially resembles each attack stage.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

import numpy as np

DAY = 86400
USERS = ["arjun", "priya", "rahul", "sneha", "vikram", "ananya", "svc_backup",
         "svc_jenkins", "admin", "dev_ops"]
HOSTS = [f"srv-{i:02d}" for i in range(1, 16)] + [f"wks-{i:02d}" for i in range(1, 25)]
GEO = {"Pune": (18.52, 73.86), "Mumbai": (19.08, 72.88), "Bengaluru": (12.97, 77.59),
       "Singapore": (1.35, 103.82), "Frankfurt": (50.11, 8.68),
       "Moscow": (55.75, 37.62), "Lagos": (6.52, 3.38)}
INTERNAL_IPS = [f"10.0.{a}.{b}" for a in range(1, 6) for b in range(1, 40)]


@dataclass
class Event:
    ts: float
    source: str          # auth | process | network | cloud
    event_type: str
    user: str
    host: str
    src_ip: str
    dest_ip: str = ""
    city: str = "Pune"
    outcome: str = "success"
    detail: str = ""
    bytes_out: float = 0.0
    meta: dict = field(default_factory=dict)


def _benign(rng, out: list[Event]) -> None:
    for day in range(7):
        for user in USERS:
            if user.startswith("svc_"):
                # service accounts: regular, scheduled, no humans
                for h in range(0, 24, 2):
                    out.append(Event(day * DAY + h * 3600 + rng.uniform(0, 60),
                                     "auth", "logon", user,
                                     "srv-01" if user == "svc_backup" else "srv-04",
                                     "10.0.1.5", city="Pune",
                                     detail="scheduled task"))
                continue
            n = int(rng.poisson(14))
            for _ in range(n):
                hour = float(np.clip(rng.normal(13, 3.2), 6, 22))
                city = "Pune" if rng.random() > 0.08 else \
                    str(rng.choice(["Mumbai", "Bengaluru"]))
                host = str(rng.choice(HOSTS))
                ok = rng.random() > 0.05
                out.append(Event(day * DAY + hour * 3600, "auth",
                                 "logon", user, host,
                                 str(rng.choice(INTERNAL_IPS)), city=city,
                                 outcome="success" if ok else "failure",
                                 detail="interactive"))
                if rng.random() < 0.5:
                    out.append(Event(day * DAY + hour * 3600 + rng.uniform(1, 600),
                                     "process", "process_create", user, host,
                                     str(rng.choice(INTERNAL_IPS)), city=city,
                                     detail=str(rng.choice(
                                         ["chrome.exe", "code.exe", "python.exe",
                                          "excel.exe", "teams.exe", "git.exe"]))))
                if rng.random() < 0.35:
                    out.append(Event(day * DAY + hour * 3600 + rng.uniform(1, 900),
                                     "network", "connection", user, host,
                                     str(rng.choice(INTERNAL_IPS)),
                                     dest_ip=f"52.{rng.integers(0,255)}."
                                             f"{rng.integers(0,255)}.10",
                                     city=city,
                                     bytes_out=float(rng.lognormal(9.5, 1.4))))
            # occasional legitimate out-of-hours work
            if rng.random() < 0.12:
                out.append(Event(day * DAY + rng.uniform(1, 5) * 3600, "auth",
                                 "logon", user, str(rng.choice(HOSTS)),
                                 str(rng.choice(INTERNAL_IPS)),
                                 detail="late shift"))
        # benign cloud activity
        for _ in range(int(rng.poisson(25))):
            out.append(Event(day * DAY + rng.uniform(0, DAY), "cloud",
                             str(rng.choice(["GetObject", "DescribeInstances",
                                             "ListBuckets", "AssumeRole"])),
                             str(rng.choice(USERS)), "aws",
                             str(rng.choice(INTERNAL_IPS)),
                             detail="routine api call"))


def _intrusion(rng, out: list[Event]) -> list[dict]:
    """A full attack chain on day 4-6, each stage individually plausible."""
    truth = []
    attacker_ip = "185.220.101.44"
    victim = "priya"
    t0 = 4 * DAY + 2.5 * 3600            # 02:30 on day 4

    # Stage 1 - credential brute force from a foreign IP
    for i in range(140):
        out.append(Event(t0 + i * 11 + rng.uniform(0, 4), "auth", "logon",
                         victim, "srv-07", attacker_ip, city="Moscow",
                         outcome="failure", detail="ssh"))
    out.append(Event(t0 + 140 * 11, "auth", "logon", victim, "srv-07",
                     attacker_ip, city="Moscow", outcome="success", detail="ssh"))
    truth.append({"stage": "T1110 Brute Force", "ts": t0, "user": victim,
                  "host": "srv-07"})

    # Stage 2 - impossible travel (same account, Pune 40 minutes later)
    out.append(Event(t0 + 2400, "auth", "logon", victim, "wks-03",
                     "10.0.2.11", city="Pune", outcome="success",
                     detail="interactive"))
    truth.append({"stage": "T1078 Valid Accounts / impossible travel",
                  "ts": t0 + 2400, "user": victim, "host": "wks-03"})

    # Stage 3 - discovery and credential dumping
    t1 = t0 + 3600
    for i, proc in enumerate(["whoami.exe", "net.exe", "nltest.exe",
                              "powershell.exe -enc SQBFAFgA", "lsass_dump.exe",
                              "mimikatz.exe"]):
        out.append(Event(t1 + i * 90, "process", "process_create", victim,
                         "srv-07", attacker_ip, city="Moscow", detail=proc))
    truth.append({"stage": "T1003 OS Credential Dumping", "ts": t1,
                  "user": victim, "host": "srv-07"})

    # Stage 4 - lateral movement across many hosts with one account
    t2 = t1 + 2 * 3600
    for i, host in enumerate(["srv-02", "srv-05", "srv-09", "srv-11", "srv-12",
                              "srv-13", "wks-07", "wks-12"]):
        out.append(Event(t2 + i * 240, "auth", "logon", victim, host,
                         "10.0.2.11", city="Pune", outcome="success",
                         detail="remote smb"))
    truth.append({"stage": "T1021 Lateral Movement", "ts": t2,
                  "user": victim, "host": "multiple"})

    # Stage 5 - privilege escalation via a new admin account
    t3 = t2 + 3 * 3600
    out.append(Event(t3, "cloud", "CreateUser", victim, "aws", "10.0.2.11",
                     detail="created user 'sys_maint'"))
    out.append(Event(t3 + 60, "cloud", "AttachUserPolicy", victim, "aws",
                     "10.0.2.11", detail="AdministratorAccess -> sys_maint"))
    truth.append({"stage": "T1098 Account Manipulation", "ts": t3,
                  "user": victim, "host": "aws"})

    # Stage 6 - C2 beaconing: fixed interval with small jitter
    t4 = t3 + 1800
    for i in range(90):
        out.append(Event(t4 + i * 300 + rng.normal(0, 4), "network",
                         "connection", victim, "srv-07", "10.0.2.11",
                         dest_ip="91.219.236.17", city="Pune",
                         bytes_out=float(rng.normal(820, 40))))
    truth.append({"stage": "T1071 C2 Beaconing", "ts": t4, "user": victim,
                  "host": "srv-07"})

    # Stage 7 - bulk exfiltration
    t5 = t4 + 90 * 300
    for i in range(14):
        out.append(Event(t5 + i * 120, "network", "connection", victim,
                         "srv-07", "10.0.2.11", dest_ip="91.219.236.17",
                         bytes_out=float(rng.lognormal(16.0, 0.4))))
    out.append(Event(t5 + 1800, "cloud", "GetObject", "sys_maint", "aws",
                     "10.0.2.11", detail="s3://finance-prod/* (4,812 objects)"))
    truth.append({"stage": "T1048 Exfiltration", "ts": t5, "user": victim,
                  "host": "srv-07"})
    return truth


def generate(seed: int = 9):
    rng = np.random.default_rng(seed)
    out: list[Event] = []
    _benign(rng, out)
    truth = _intrusion(rng, out)
    out.sort(key=lambda e: e.ts)
    return out, truth
