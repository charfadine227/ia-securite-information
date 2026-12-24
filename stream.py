"""Sources de flux réseau en temps réel.

- SimulatedStream : rejoue des flux du jeu de données comme s'ils arrivaient en direct
  (avec adresses IP et horodatage), sans aucune installation supplémentaire.
- KafkaStream : lit les flux publiés dans un topic Apache Kafka (architecture Big Data).
  Voir producer.py et docker-compose.yml.
"""
import json
from datetime import datetime
import numpy as np
import pandas as pd

from config import FEATURE_NAMES, BENIGN

ATTACKER_IPS = {
    "DDoS": ["185.220.101.{}", "45.155.205.{}"], "PortScan": ["91.240.118.{}"],
    "BruteForce": ["103.145.13.{}"], "WebAttack": ["146.70.38.{}"],
    "Botnet": ["192.168.10.{}"], "Infiltration": ["192.168.10.{}"],
}


class SimulatedStream:
    def __init__(self, data: pd.DataFrame, seed=0):
        self.rng = np.random.default_rng(seed)
        self.benign = data[data.label == BENIGN]
        self.attacks = {l: g for l, g in data[data.label != BENIGN].groupby("label")}

    def next_batch(self, n, attack_ratio=0.15):
        """Renvoie n flux ; attack_ratio règle la part d'attaques (scénario de démonstration)."""
        n_att = self.rng.binomial(n, attack_ratio)
        parts = [self.benign.sample(n - n_att, random_state=int(self.rng.integers(1e9)))]
        if n_att:
            labels = self.rng.choice(list(self.attacks), n_att)
            for l in set(labels):
                k = int((labels == l).sum())
                parts.append(self.attacks[l].sample(k, replace=True, random_state=int(self.rng.integers(1e9))))
        batch = pd.concat(parts).sample(frac=1, random_state=int(self.rng.integers(1e9))).reset_index(drop=True)
        return self._decorate(batch)

    def _decorate(self, b):
        now = datetime.now()
        src, dst = [], []
        for lab in b.label:
            if lab in ATTACKER_IPS:
                src.append(self.rng.choice(ATTACKER_IPS[lab]).format(self.rng.integers(2, 30)))
            else:
                src.append(f"192.168.1.{self.rng.integers(2, 250)}")
            dst.append(f"10.0.0.{self.rng.integers(2, 40)}" if lab != BENIGN or self.rng.random() < .3
                       else f"{self.rng.integers(20, 220)}.{self.rng.integers(0, 255)}.{self.rng.integers(0, 255)}.{self.rng.integers(1, 254)}")
        b = b.copy()
        b["src_ip"], b["dst_ip"], b["timestamp"] = src, dst, now
        return b


class KafkaStream:
    """Consomme les flux JSON publiés par producer.py (pip install kafka-python)."""

    def __init__(self, topic="network-flows", servers="localhost:9092"):
        from kafka import KafkaConsumer
        self.consumer = KafkaConsumer(topic, bootstrap_servers=servers, auto_offset_reset="latest",
                                      value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                                      consumer_timeout_ms=500)

    def next_batch(self, n, attack_ratio=None):
        rows = []
        for msg in self.consumer:
            rows.append(msg.value)
            if len(rows) >= n:
                break
        if not rows:
            return pd.DataFrame(columns=FEATURE_NAMES + ["label", "src_ip", "dst_ip", "timestamp"])
        b = pd.DataFrame(rows)
        b["timestamp"] = datetime.now()
        for c in ("src_ip", "dst_ip"):
            if c not in b:
                b[c] = "inconnue"
        if "label" not in b:
            b["label"] = "?"
        return b
