"""Préparation des données.

Deux sources possibles :
  1. generate_synthetic() : génère des flux réseau réalistes (mêmes colonnes que CIC-IDS2017)
     pour faire tourner la plateforme sans télécharger de jeu de données.
  2. load_cicids2017(dossier) : charge les vrais fichiers CSV de CIC-IDS2017
     (https://www.unb.ca/cic/datasets/ids-2017.html) et les convertit au même format.
"""
from pathlib import Path
import numpy as np
import pandas as pd

from config import FEATURES, FEATURE_NAMES, KNOWN_CLASSES, ZERO_DAY_CLASS, RANDOM_STATE


def _lognormal(rng, median, sigma, n):
    return rng.lognormal(np.log(median), sigma, n)


def _make_flows(rng, n, *, duration, fwd_pk, bwd_pk, fwd_len, bwd_len, ports,
                syn, ack, rst, psh, win, sig=0.6):
    """Construit n flux à partir de paramètres médians, avec bruit log-normal."""
    d = {}
    d["flow_duration"] = _lognormal(rng, duration, sig + 0.3, n)
    d["fwd_packets"] = np.maximum(1, np.round(_lognormal(rng, fwd_pk, sig, n)))
    d["bwd_packets"] = np.maximum(0, np.round(_lognormal(rng, bwd_pk + 0.01, sig, n) * (bwd_pk > 0)))
    d["fwd_pkt_len_mean"] = _lognormal(rng, fwd_len + 0.01, sig * 0.8, n) * (fwd_len > 0)
    d["bwd_pkt_len_mean"] = _lognormal(rng, bwd_len + 0.01, sig * 0.8, n) * (bwd_len > 0) * (d["bwd_packets"] > 0)
    d["fwd_bytes"] = d["fwd_packets"] * d["fwd_pkt_len_mean"]
    d["bwd_bytes"] = d["bwd_packets"] * d["bwd_pkt_len_mean"]
    secs = d["flow_duration"] / 1e6
    total_pk = d["fwd_packets"] + d["bwd_packets"]
    d["flow_bytes_s"] = (d["fwd_bytes"] + d["bwd_bytes"]) / secs
    d["flow_packets_s"] = total_pk / secs
    d["flow_iat_mean"] = d["flow_duration"] / np.maximum(1, total_pk - 1)
    d["syn_flag_count"] = rng.binomial(1, syn, n)
    d["ack_flag_count"] = rng.binomial(1, ack, n)
    d["rst_flag_count"] = rng.binomial(1, rst, n)
    d["psh_flag_count"] = rng.binomial(1, psh, n)
    d["dst_port"] = ports(n) if callable(ports) else rng.choice(ports, n)
    d["init_win_fwd"] = win(n) if callable(win) else rng.choice(win, n)
    d["avg_packet_size"] = (d["fwd_bytes"] + d["bwd_bytes"]) / total_pk
    return pd.DataFrame(d)[FEATURE_NAMES]


def generate_synthetic(n_total=60_000, seed=RANDOM_STATE):
    """Jeu de données synthétique : ~80 % trafic normal, 20 % attaques (dont une classe zero-day)."""
    rng = np.random.default_rng(seed)
    shares = {"BENIGN": 0.78, "DDoS": 0.06, "PortScan": 0.05, "BruteForce": 0.035,
              "WebAttack": 0.025, "Botnet": 0.02, ZERO_DAY_CLASS: 0.01}
    win_std = [8192, 29200, 64240, 65535]
    gens = {
        "BENIGN": dict(duration=4e5, fwd_pk=9, bwd_pk=11, fwd_len=180, bwd_len=650,
                       ports=lambda n: rng.choice([443, 80, 53, 22, 3389, 8080, 25], n, p=[.55, .2, .12, .04, .03, .03, .03]),
                       syn=.3, ack=.85, rst=.05, psh=.5, win=win_std, sig=0.9),
        "DDoS": dict(duration=9e4, fwd_pk=6, bwd_pk=3, fwd_len=60, bwd_len=1500, ports=[80],
                     syn=.5, ack=.9, rst=.1, psh=.9, win=[225, 256, 29200], sig=0.5),
        "PortScan": dict(duration=60, fwd_pk=1, bwd_pk=1, fwd_len=2, bwd_len=6,
                         ports=lambda n: rng.integers(1, 65535, n), syn=.95, ack=.1, rst=.9, psh=.02,
                         win=[1024, 29200], sig=0.5),
        "BruteForce": dict(duration=4e6, fwd_pk=18, bwd_pk=24, fwd_len=45, bwd_len=60, ports=[21, 22],
                           syn=.4, ack=.95, rst=.2, psh=.95, win=[29200, 64240], sig=0.4),
        "WebAttack": dict(duration=5e6, fwd_pk=5, bwd_pk=4, fwd_len=420, bwd_len=500, ports=[80, 443],
                          syn=.3, ack=.9, rst=.05, psh=.8, win=[8192, 29200, 65535], sig=0.7),
        "Botnet": dict(duration=6e4, fwd_pk=3, bwd_pk=3, fwd_len=110, bwd_len=90,
                       ports=lambda n: rng.choice([8080, 6667, 1337], n),
                       syn=.2, ack=.95, rst=.0, psh=.7, win=[8192, 16384], sig=0.35),
        # Exfiltration de données par une machine interne compromise : jamais vue à l'entraînement.
        ZERO_DAY_CLASS: dict(duration=3e7, fwd_pk=900, bwd_pk=60, fwd_len=1300, bwd_len=40,
                             ports=lambda n: rng.choice([444, 4444, 8443], n),
                             syn=.1, ack=.95, rst=.0, psh=.95, win=[65535], sig=0.4),
    }
    parts = []
    for label, share in shares.items():
        df = _make_flows(rng, int(n_total * share), **gens[label])
        df["label"] = label
        parts.append(df)
    data = pd.concat(parts, ignore_index=True).sample(frac=1, random_state=seed).reset_index(drop=True)
    return data


CIC_LABEL_MAP = {
    "BENIGN": "BENIGN", "DDoS": "DDoS", "DoS Hulk": "DDoS", "DoS GoldenEye": "DDoS",
    "DoS slowloris": "DDoS", "DoS Slowhttptest": "DDoS", "PortScan": "PortScan",
    "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce", "Bot": "Botnet",
    "Infiltration": ZERO_DAY_CLASS,
}


def load_cicids2017(folder):
    """Charge les CSV CIC-IDS2017 d'un dossier et les met au format de la plateforme."""
    frames = []
    for f in sorted(Path(folder).glob("*.csv")):
        df = pd.read_csv(f, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    rename = {cic: key for key, (cic, _) in FEATURES.items()}
    df = df.rename(columns=rename)
    df["label"] = df["Label"].astype(str).str.strip().map(
        lambda l: "WebAttack" if l.startswith("Web Attack") else CIC_LABEL_MAP.get(l))
    df = df.dropna(subset=["label"])
    df = df[FEATURE_NAMES + ["label"]].replace([np.inf, -np.inf], np.nan).dropna()
    return df.reset_index(drop=True)


if __name__ == "__main__":
    import argparse
    from config import DATA_DIR
    p = argparse.ArgumentParser(description="Prépare le jeu de données")
    p.add_argument("--cic", help="dossier contenant les CSV CIC-IDS2017 (sinon : données synthétiques)")
    p.add_argument("--n", type=int, default=60_000)
    a = p.parse_args()
    data = load_cicids2017(a.cic) if a.cic else generate_synthetic(a.n)
    out = DATA_DIR / "flows.csv"
    data.to_csv(out, index=False)
    print(f"{len(data)} flux enregistrés dans {out}")
    print(data["label"].value_counts().to_string())
