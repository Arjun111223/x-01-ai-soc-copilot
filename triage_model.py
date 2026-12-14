"""Supervised triage model: learns which incidents analysts actually escalate.

The SOC's real problem is not detection, it is deciding what to work on. This
learns an escalation probability from historical analyst dispositions, so alert
ranking reflects what the team has treated as real rather than a hand-tuned
severity table.
"""
from __future__ import annotations

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import train_test_split

FEATURES = ["n_detections", "n_techniques", "n_tactics", "max_severity",
            "sum_severity", "span_hours", "has_credential_access",
            "has_exfiltration", "has_c2", "is_service_account",
            "off_hours_fraction", "distinct_hosts", "external_source"]


def synth_history(n: int = 4000, seed: int = 3):
    """Historical incidents with analyst dispositions.

    Ground truth encodes how a competent analyst actually behaves: breadth
    across the kill chain and credential access / exfiltration drive
    escalation, while single noisy techniques and service-account activity
    are usually closed as benign.
    """
    rng = np.random.default_rng(seed)
    n_det = rng.integers(1, 16, n)
    n_tech = np.minimum(n_det, rng.integers(1, 9, n))
    n_tac = np.minimum(n_tech, rng.integers(1, 7, n))
    max_sev = rng.choice([10, 30, 60, 90], n, p=[.35, .3, .22, .13])
    sum_sev = max_sev * n_det * rng.uniform(0.4, 1.0, n)
    span = rng.gamma(2.0, 3.0, n)
    cred = (rng.random(n) < 0.12).astype(float)
    exfil = (rng.random(n) < 0.08).astype(float)
    c2 = (rng.random(n) < 0.09).astype(float)
    svc = (rng.random(n) < 0.22).astype(float)
    offh = rng.beta(1.6, 4.0, n)
    hosts = rng.integers(1, 25, n)
    ext = (rng.random(n) < 0.3).astype(float)

    z = (-3.6
         + 0.72 * n_tech
         + 0.030 * max_sev
         + 2.3 * cred
         + 2.6 * exfil
         + 1.9 * c2
         - 1.7 * svc                      # service accounts are usually benign
         + 0.9 * offh
         + 0.045 * hosts
         + 0.6 * ext
         - 0.05 * span)
    p = 1 / (1 + np.exp(-z))
    y = (rng.random(n) < p).astype(int)

    X = np.c_[n_det, n_tech, n_tac, max_sev, sum_sev, span, cred, exfil, c2,
              svc, offh, hosts, ext]
    return X, y


class TriageModel:
    def __init__(self):
        self.clf = GradientBoostingClassifier(n_estimators=240, max_depth=3,
                                              learning_rate=0.06,
                                              random_state=0)
        self.metrics: dict = {}

    def fit(self) -> dict:
        X, y = synth_history()
        Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3,
                                              stratify=y, random_state=0)
        self.clf.fit(Xtr, ytr)
        p = self.clf.predict_proba(Xte)[:, 1]
        self.metrics = {
            "escalation_rate": float(y.mean()),
            "roc_auc": float(roc_auc_score(yte, p)),
            "pr_auc": float(average_precision_score(yte, p)),
            "n_train": int(len(Xtr)),
        }
        return self.metrics

    def importances(self) -> list[tuple[str, float]]:
        return sorted(zip(FEATURES, self.clf.feature_importances_),
                      key=lambda t: -t[1])

    def score(self, feats: dict) -> float:
        x = np.array([[feats.get(f, 0.0) for f in FEATURES]], dtype=float)
        return float(self.clf.predict_proba(x)[0, 1])
