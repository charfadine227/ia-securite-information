"""Entraînement et évaluation des modèles.

Usage :  python src/train.py            (utilise data/flows.csv, le génère s'il n'existe pas)
"""
import json
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

from config import (DATA_DIR, MODELS_DIR, REPORTS_DIR, FEATURE_NAMES, BENIGN,
                    ZERO_DAY_CLASS, UNKNOWN_LABEL, RANDOM_STATE)
from data import generate_synthetic


def main():
    path = DATA_DIR / "flows.csv"
    if not path.exists():
        generate_synthetic().to_csv(path, index=False)
    data = pd.read_csv(path)

    # Les attaques zero-day sont mises de côté : le modèle ne les voit jamais à l'entraînement.
    zero_day = data[data.label == ZERO_DAY_CLASS]
    known = data[data.label != ZERO_DAY_CLASS]
    train, test = train_test_split(known, test_size=0.3, stratify=known.label, random_state=RANDOM_STATE)
    X_tr, y_tr = train[FEATURE_NAMES], train.label

    # 1) Modèle supervisé : attaques connues
    t = time.time()
    clf = RandomForestClassifier(n_estimators=120, max_depth=16, min_samples_leaf=2,
                                 class_weight="balanced_subsample", n_jobs=-1, random_state=RANDOM_STATE)
    clf.fit(X_tr, y_tr)
    print(f"Random Forest entraîné en {time.time() - t:.1f} s")

    # 2) Modèle non supervisé : appris uniquement sur le trafic normal
    benign_tr = np.log1p(X_tr[y_tr == BENIGN].clip(lower=0))
    iso = IsolationForest(n_estimators=300, max_samples=2048, contamination="auto", random_state=RANDOM_STATE, n_jobs=-1)
    iso.fit(benign_tr)
    scores = -iso.score_samples(benign_tr)
    iso_threshold = float(np.quantile(scores, 0.995))  # ~0,5 % de fausses alertes visées sur le normal

    benign_raw = X_tr[y_tr == BENIGN]
    logb = np.log1p(benign_raw.clip(lower=0))
    q1, q3 = logb.quantile(0.25).values, logb.quantile(0.75).values
    bundle = {
        "clf": clf, "iso": iso, "iso_threshold": iso_threshold,
        "baseline": benign_raw.median().to_dict(),
        "log_med": logb.median().values, "log_iqr": np.maximum(q3 - q1, 0.1),
    }
    joblib.dump(bundle, MODELS_DIR / "bundle.joblib", compress=3)

    # 3) Évaluation
    from detector import Detector
    det = Detector()
    y_pred = clf.predict(test[FEATURE_NAMES])
    report = classification_report(test.label, y_pred, output_dict=True, zero_division=0)
    print(classification_report(test.label, y_pred, digits=3, zero_division=0))

    # Détection hybride sur trafic normal de test + attaques zero-day
    iso_test = lambda X: -iso.score_samples(np.log1p(X.clip(lower=0)))
    benign_te = test[test.label == BENIGN][FEATURE_NAMES]
    benign_pred = clf.predict(benign_te)
    fp_hybrid = np.mean((benign_pred != BENIGN) | (iso_test(benign_te) > iso_threshold))
    zd_X = zero_day[FEATURE_NAMES]
    zd_sup = clf.predict(zd_X)
    zd_iso = iso_test(zd_X) > iso_threshold
    zd_rate_sup = float(np.mean(zd_sup != BENIGN))
    zd_rate_hybrid = float(np.mean((zd_sup != BENIGN) | zd_iso))

    # Latence moyenne d'analyse complète (décision + explication SHAP)
    sample = pd.concat([test.sample(150, random_state=1), zero_day.head(50)])
    lat = [det.analyze(r)["latency_ms"] for _, r in sample[FEATURE_NAMES].iterrows()]

    metrics = {
        "n_flux_total": int(len(data)), "n_train": int(len(train)), "n_test": int(len(test)),
        "accuracy": report["accuracy"],
        "f1_macro": f1_score(test.label, y_pred, average="macro"),
        "par_classe": {c: {"precision": report[c]["precision"], "rappel": report[c]["recall"],
                           "f1": report[c]["f1-score"]} for c in clf.classes_},
        "zero_day_detectes_modele_supervise_seul": zd_rate_sup,
        "zero_day_detectes_plateforme_hybride": zd_rate_hybrid,
        "taux_fausses_alertes_trafic_normal": float(fp_hybrid),
        "latence_moyenne_ms": float(np.mean(lat)), "latence_p95_ms": float(np.percentile(lat, 95)),
        "seuil_anomalie": iso_threshold,
    }
    cm = confusion_matrix(test.label, y_pred, labels=clf.classes_)
    pd.DataFrame(cm, index=clf.classes_, columns=clf.classes_).to_csv(REPORTS_DIR / "matrice_confusion.csv")
    (REPORTS_DIR / "metriques.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False))
    imp = pd.Series(clf.feature_importances_, index=FEATURE_NAMES).sort_values(ascending=False)
    imp.to_csv(REPORTS_DIR / "importance_caracteristiques.csv", header=["importance"])

    print(f"Attaques zero-day détectées : modèle supervisé seul {zd_rate_sup:.1%} "
          f"→ plateforme hybride {zd_rate_hybrid:.1%}")
    print(f"Taux de fausses alertes sur trafic normal : {fp_hybrid:.2%}")
    print(f"Latence moyenne (décision + explication) : {np.mean(lat):.1f} ms")


if __name__ == "__main__":
    main()
