"""Moteur de détection hybride + explication des alertes en français.

Pour chaque flux réseau :
  1. le modèle supervisé (Random Forest) reconnaît les attaques connues ;
  2. le modèle non supervisé (Isolation Forest, entraîné sur le trafic normal uniquement)
     repère les comportements anormaux jamais vus (attaques zero-day) ;
  3. SHAP calcule la contribution de chaque caractéristique à la décision ;
  4. un générateur de texte traduit cette contribution en explication lisible + actions conseillées.
"""
import time
import joblib
import numpy as np
import pandas as pd
import shap

from config import (MODELS_DIR, FEATURE_NAMES, LABEL_FR, BENIGN, UNKNOWN_LABEL, ATTACK_INFO)

FLAGS = {"syn_flag_count", "ack_flag_count", "rst_flag_count", "psh_flag_count"}


def fmt(x):
    """Format numérique à la française : 12 345,6"""
    if abs(x) >= 100 or float(x).is_integer():
        return f"{x:,.0f}".replace(",", " ")
    return f"{x:,.2f}".replace(",", " ").replace(".", ",")


class Detector:
    def __init__(self, models_dir=MODELS_DIR):
        b = joblib.load(models_dir / "bundle.joblib")
        self.clf = b["clf"]
        self.iso = b["iso"]
        self.iso_threshold = b["iso_threshold"]
        self.baseline = b["baseline"]          # médiane du trafic normal par caractéristique
        self.log_med = b["log_med"]            # pour l'explication des anomalies
        self.log_iqr = b["log_iqr"]
        self.clf.n_jobs = 1   # analyse flux par flux : pas de parallélisme (plus rapide)
        self.iso.n_jobs = 1
        self.classes = list(self.clf.classes_)
        self.explainer = shap.TreeExplainer(self.clf)

    # ------------------------------------------------------------------ décision
    def analyze(self, flow):
        """flow : dict ou pandas.Series avec les caractéristiques. Renvoie un dict de résultat."""
        return self.analyze_batch(pd.DataFrame([{f: float(flow[f]) for f in FEATURE_NAMES}]))[0]

    def analyze_batch(self, X):
        """Analyse un lot de flux (DataFrame). Un dict de résultat par flux."""
        t0 = time.perf_counter()
        X = X[FEATURE_NAMES].astype(float).reset_index(drop=True)
        proba = self.clf.predict_proba(X)
        anomaly = -self.iso.score_samples(np.log1p(X.clip(lower=0)))
        out = []
        for i in range(len(X)):
            k = int(np.argmax(proba[i]))
            pred, conf = self.classes[k], float(proba[i, k])
            if pred != BENIGN:
                label, source = pred, "supervisé"
            elif anomaly[i] > self.iso_threshold:
                label, source = UNKNOWN_LABEL, "non supervisé"
            else:
                label, source = BENIGN, None
            res = {"label": label, "confidence": conf, "anomaly_score": float(anomaly[i]),
                   "anomaly_threshold": self.iso_threshold, "source": source, "is_alert": label != BENIGN}
            if res["is_alert"]:
                x = X.iloc[[i]]
                res["factors"] = self._shap_factors(x, k) if source == "supervisé" else self._anomaly_factors(x)
                info = ATTACK_INFO[label]
                res.update(attack_name=info["nom"], severity=info["gravite"], actions=info["actions"])
                res["explanation"] = self._text(res)
            out.append(res)
        lat = (time.perf_counter() - t0) * 1000 / max(1, len(X))
        for r in out:
            r["latency_ms"] = lat
        return out

    # ------------------------------------------------------------- explications
    def _shap_factors(self, x, k, top=4):
        sv = self.explainer.shap_values(x)
        sv = sv[k][0] if isinstance(sv, list) else sv[0, :, k]
        order = np.argsort(-sv)
        return [self._describe(f, float(x.iloc[0][f]), float(sv[i]))
                for i, f in ((i, FEATURE_NAMES[i]) for i in order[:top]) if sv[i] > 0]

    def _anomaly_factors(self, x, top=4):
        z = (np.log1p(x.clip(lower=0).iloc[0].values) - self.log_med) / self.log_iqr
        order = np.argsort(-np.abs(z))
        return [self._describe(FEATURE_NAMES[i], float(x.iloc[0, i]), float(abs(z[i])))
                for i in order[:top]]

    def _describe(self, f, value, weight):
        base = self.baseline[f]
        if f == "dst_port":
            text = f"port de destination {int(value)}"
        elif f in FLAGS:
            text = f"{LABEL_FR[f]} : {'présents' if value > 0 else 'absents'}" + \
                   (" (habituellement absents)" if value > 0 and base == 0 else
                    " (habituellement présents)" if value == 0 and base > 0 else "")
        elif base > 0 and value / base >= 2:
            r = value / base
            text = f"{LABEL_FR[f]} : {fmt(value)}, soit {fmt(round(r) if r >= 10 else round(r, 1))} fois la normale"
        elif base > 0 and value / base <= 0.5:
            text = f"{LABEL_FR[f]} : {fmt(value)}, bien en dessous de la normale (≈ {fmt(base)})"
        else:
            text = f"{LABEL_FR[f]} : {fmt(value)} (normale ≈ {fmt(base)})"
        return {"feature": f, "label": LABEL_FR[f], "value": value, "normal": base,
                "weight": weight, "text": text}

    def _text(self, r):
        if r["source"] == "supervisé":
            head = (f"Alerte « {r['attack_name']} » détectée avec une confiance de "
                    f"{r['confidence'] * 100:.0f} %.")
        else:
            head = ("Ce flux ne ressemble à aucune attaque connue, mais il s'écarte fortement du trafic normal "
                    f"(score d'anomalie {fmt(r['anomaly_score'])} pour un seuil de {fmt(r['anomaly_threshold'])}). "
                    "Il peut s'agir d'une attaque nouvelle (zero-day).")
        reasons = " ; ".join(fx["text"] for fx in r["factors"][:3])
        return f"{head} Principales raisons : {reasons}."
