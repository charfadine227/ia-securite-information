"""XAI-Sentinel — tableau de bord de détection de cyberattaques en temps réel avec explication des alertes.

Lancer :  streamlit run app.py
"""
import sys
import json
from pathlib import Path
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).parent / "src"))
from config import DATA_DIR, REPORTS_DIR, MODELS_DIR, FEATURE_NAMES, BENIGN, UNKNOWN_LABEL  # noqa: E402
from detector import Detector  # noqa: E402
from stream import SimulatedStream  # noqa: E402

st.set_page_config(page_title="XAI-Sentinel", page_icon="🛡️", layout="wide")

SEV_COLOR = {"Critique": "#C8553D", "Élevée": "#E08E2B", "Moyenne": "#D9B44A"}
TYPE_SHORT = {"DDoS": "DDoS", "PortScan": "Scan de ports", "BruteForce": "Force brute", "WebAttack": "Attaque web",
              "Botnet": "Botnet", UNKNOWN_LABEL: "Inconnue (zero-day ?)"}
TYPE_COLOR = {"DDoS": "#C8553D", "PortScan": "#D9B44A", "BruteForce": "#E08E2B", "WebAttack": "#8E5572",
              "Botnet": "#4A6FA5", UNKNOWN_LABEL: "#1B2A41"}


@st.cache_resource
def load_detector():
    if not (MODELS_DIR / "bundle.joblib").exists():
        # Première exécution (ex. sur Streamlit Community Cloud) : données + entraînement automatiques
        with st.spinner("Première exécution : génération des données et entraînement des modèles (≈ 1 minute)…"):
            from train import main as train_main
            train_main()
    return Detector()


@st.cache_resource
def load_stream():
    return SimulatedStream(pd.read_csv(DATA_DIR / "flows.csv"))


def init_state():
    ss = st.session_state
    ss.setdefault("running", False)
    ss.setdefault("n_flows", 0)
    ss.setdefault("alerts", [])          # liste de dicts (les plus récentes à la fin)
    ss.setdefault("timeline", [])        # (heure, flux, alertes)
    ss.setdefault("lat", [])
    ss.setdefault("next_id", 1)
    ss.setdefault("feedback", {})


def reset():
    for k in ("running", "n_flows", "alerts", "timeline", "lat", "next_id", "feedback"):
        st.session_state.pop(k, None)
    init_state()


def toggle_running():
    st.session_state.running = not st.session_state.running


init_state()
det, sim = load_detector(), load_stream()

# ---------------------------------------------------------------- barre latérale
with st.sidebar:
    st.markdown("## 🛡️ XAI-Sentinel")
    st.caption("IA et sécurité de l'information en Big Data")
    source = st.radio("Source des flux", ["Simulation", "Kafka"], horizontal=True,
                      help="Simulation : rejoue le jeu de données. Kafka : lit le topic « network-flows ».")
    rate = st.slider("Débit (flux par seconde)", 5, 200, 40, 5)
    attack_ratio = st.slider("Part d'attaques dans le trafic simulé", 0.0, 0.5, 0.12, 0.01,
                             disabled=source != "Simulation")
    c1, c2 = st.columns(2)
    c1.button("▶ Démarrer" if not st.session_state.running else "⏸ Pause", use_container_width=True,
              on_click=toggle_running)
    c2.button("↺ Réinitialiser", on_click=reset, use_container_width=True)
    st.divider()
    st.caption("Détection hybride : Random Forest (attaques connues) + Isolation Forest (attaques "
               "inconnues). Chaque alerte est expliquée avec SHAP.")

if source == "Kafka" and "kafka" not in st.session_state:
    try:
        from stream import KafkaStream
        st.session_state.kafka = KafkaStream()
    except Exception as e:  # noqa: BLE001
        st.sidebar.error(f"Kafka indisponible ({e}). Utilisez le mode Simulation.")
        source = "Simulation"
stream_src = st.session_state.get("kafka") if source == "Kafka" else sim

st.title("Détection de cyberattaques en temps réel")
st.caption("avec explication des alertes en langage clair")

tab_live, tab_perf, tab_about = st.tabs(["📡 Surveillance en direct", "📊 Performances du modèle", "ℹ️ À propos"])


def process_tick():
    batch = stream_src.next_batch(rate, attack_ratio)
    if batch.empty:
        return
    results = det.analyze_batch(batch)
    ss = st.session_state
    n_alerts = 0
    for row, r in zip(batch.to_dict("records"), results):
        ss.lat.append(r["latency_ms"])
        if r["is_alert"]:
            n_alerts += 1
            ss.alerts.append({
                "id": ss.next_id, "heure": row["timestamp"].strftime("%H:%M:%S"),
                "source": row["src_ip"], "destination": f"{row['dst_ip']}:{int(row['dst_port'])}",
                "type": r["label"], "nom": r["attack_name"], "gravite": r["severity"],
                "confiance": r["confidence"] if r["source"] == "supervisé" else None,
                "detecteur": r["source"], "explication": r["explanation"], "facteurs": r["factors"],
                "actions": r["actions"], "flow": {f: row[f] for f in FEATURE_NAMES},
            })
            ss.next_id += 1
    ss.n_flows += len(batch)
    ss.alerts = ss.alerts[-300:]
    ss.lat = ss.lat[-2000:]
    ss.timeline.append((datetime.now().strftime("%H:%M:%S"), len(batch), n_alerts))
    ss.timeline = ss.timeline[-90:]


def save_feedback(alert, verdict):
    st.session_state.feedback[alert["id"]] = verdict
    rec = dict(alert["flow"], type_detecte=alert["type"], verdict_analyste=verdict,
               horodatage=datetime.now().isoformat(timespec="seconds"))
    path = REPORTS_DIR / "retours_analyste.csv"
    pd.DataFrame([rec]).to_csv(path, mode="a", header=not path.exists(), index=False)


@st.fragment(run_every=1.0)
def live_panel():
    ss = st.session_state
    if ss.running:
        process_tick()
    alerts = ss.alerts
    n_zero = sum(a["type"] == UNKNOWN_LABEL for a in alerts)
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Flux analysés", f"{ss.n_flows:,}".replace(",", " "))
    k2.metric("Alertes", len(alerts))
    k3.metric("Taux d'alerte", f"{(len(alerts) / ss.n_flows * 100 if ss.n_flows else 0):.1f} %".replace(".", ","))
    k4.metric("Attaques inconnues", n_zero)
    k5.metric("Latence moyenne", f"{(sum(ss.lat) / len(ss.lat) if ss.lat else 0):.1f} ms/flux".replace(".", ","))

    g1, g2 = st.columns([3, 2])
    with g1:
        tl = pd.DataFrame(ss.timeline, columns=["heure", "flux", "alertes"])
        fig = go.Figure()
        fig.add_bar(x=tl.heure, y=tl.flux - tl.alertes, name="Trafic normal", marker_color="#B8C9CB")
        fig.add_bar(x=tl.heure, y=tl.alertes, name="Alertes", marker_color="#C8553D")
        fig.update_layout(barmode="stack", height=280, margin=dict(l=10, r=10, t=30, b=10),
                          title="Flux par seconde", legend=dict(orientation="h", y=1.15, x=1, xanchor="right"))
        st.plotly_chart(fig, use_container_width=True, key="tl")
    with g2:
        if alerts:
            counts = pd.Series([TYPE_SHORT[a["type"]] for a in alerts]).value_counts()
            fig = px.bar(x=counts.values, y=counts.index, orientation="h", color=counts.index,
                         color_discrete_map={TYPE_SHORT[k]: v for k, v in TYPE_COLOR.items()}, title="Alertes par type")
            fig.update_layout(height=280, showlegend=False, margin=dict(l=10, r=10, t=30, b=10),
                              xaxis_title=None, yaxis_title=None)
            st.plotly_chart(fig, use_container_width=True, key="types")
        else:
            st.info("Aucune alerte pour l'instant. Cliquez sur ▶ Démarrer.")

    if not alerts:
        return
    st.subheader("Dernières alertes")
    tab = pd.DataFrame([{k: a[k] for k in ("id", "heure", "source", "destination")} |
                        {"nom": TYPE_SHORT[a["type"]], "gravite": a["gravite"]} |
                        {"confiance": f"{a['confiance'] * 100:.0f} %" if a["confiance"] else "—",
                         "statut": ss.feedback.get(a["id"], "à vérifier")} for a in reversed(alerts[-12:])])
    st.dataframe(tab.rename(columns={"nom": "type d'attaque", "gravite": "gravité"}),
                 hide_index=True, use_container_width=True, height=300)

    st.subheader("🔍 Pourquoi cette alerte ?")
    by_id = {a["id"]: a for a in alerts}
    ids = [a["id"] for a in reversed(alerts)]
    follow = st.toggle("Suivre automatiquement la dernière alerte", value=True, key="follow")
    if follow or st.session_state.get("sel_alert") not in by_id:
        st.session_state.sel_alert = ids[0]
    sel = st.selectbox("Choisir une alerte", ids, key="sel_alert",
                       format_func=lambda i: f"#{i} · {by_id[i]['heure']} · {by_id[i]['nom']} · {by_id[i]['source']}")
    a = by_id.get(sel)
    if not a:
        return
    left, right = st.columns([3, 2])
    with left:
        color = SEV_COLOR.get(a["gravite"], "#555")
        st.markdown(f"<span style='background:{color};color:white;padding:3px 10px;border-radius:12px'>"
                    f"Gravité : {a['gravite']}</span> &nbsp; détecteur <b>{a['detecteur']}</b>",
                    unsafe_allow_html=True)
        st.info(a["explication"])
        st.markdown("**Actions recommandées**")
        for act in a["actions"]:
            st.markdown(f"- {act}")
        b1, b2, _ = st.columns([1, 1, 1])
        if b1.button("✅ Attaque confirmée", key=f"ok{a['id']}"):
            save_feedback(a, "confirmée")
        if b2.button("❌ Faux positif", key=f"fp{a['id']}"):
            save_feedback(a, "faux positif")
        if a["id"] in ss.feedback:
            st.caption(f"Retour enregistré : {ss.feedback[a['id']]} (servira au réentraînement du modèle)")
    with right:
        f = pd.DataFrame(a["facteurs"])
        title = "Contribution à la décision (SHAP)" if a["detecteur"] == "supervisé" else "Écart au trafic normal"
        fig = px.bar(f.iloc[::-1], x="weight", y="label", orientation="h", title=title,
                     color_discrete_sequence=[TYPE_COLOR.get(a["type"], "#0F7173")])
        fig.update_layout(height=260, margin=dict(l=10, r=10, t=40, b=10), xaxis_title=None, yaxis_title=None)
        st.plotly_chart(fig, use_container_width=True, key=f"shap{a['id']}")


with tab_live:
    live_panel()

with tab_perf:
    mpath = REPORTS_DIR / "metriques.json"
    if mpath.exists():
        m = json.loads(mpath.read_text())
        c = st.columns(4)
        c[0].metric("Exactitude", f"{m['accuracy'] * 100:.1f} %".replace(".", ","))
        c[1].metric("F1 macro", f"{m['f1_macro'] * 100:.1f} %".replace(".", ","))
        c[2].metric("Attaques inconnues détectées", f"{m['zero_day_detectes_plateforme_hybride'] * 100:.0f} %",
                    f"+{(m['zero_day_detectes_plateforme_hybride'] - m['zero_day_detectes_modele_supervise_seul']) * 100:.0f} pts vs modèle seul")
        c[3].metric("Fausses alertes (trafic normal)", f"{m['taux_fausses_alertes_trafic_normal'] * 100:.1f} %".replace(".", ","))
        p1, p2 = st.columns(2)
        with p1:
            cm = pd.read_csv(REPORTS_DIR / "matrice_confusion.csv", index_col=0)
            cmn = cm.div(cm.sum(axis=1), axis=0)
            fig = px.imshow(cmn, text_auto=".2f", color_continuous_scale="Teal", title="Matrice de confusion (normalisée)",
                            labels=dict(x="Prédit", y="Réel", color="part"))
            fig.update_layout(height=420)
            st.plotly_chart(fig, use_container_width=True)
        with p2:
            imp = pd.read_csv(REPORTS_DIR / "importance_caracteristiques.csv", index_col=0).head(10)
            from config import LABEL_FR
            imp.index = [LABEL_FR[i] for i in imp.index]
            fig = px.bar(imp.iloc[::-1], x="importance", orientation="h", title="Caractéristiques les plus utiles",
                         color_discrete_sequence=["#0F7173"])
            fig.update_layout(height=420, yaxis_title=None)
            st.plotly_chart(fig, use_container_width=True)
        st.dataframe(pd.DataFrame(m["par_classe"]).T.style.format("{:.3f}"), use_container_width=True)
    else:
        st.warning("Lancez  python src/train.py  pour générer les métriques.")

with tab_about:
    st.markdown("""
### Valeur ajoutée de la plateforme
1. **Alertes expliquées** : chaque alerte indique *pourquoi* elle a été levée (méthode SHAP), en français clair,
   avec les actions à mener. Les systèmes de détection classiques par IA sont des « boîtes noires ».
2. **Détection hybride** : un modèle supervisé reconnaît les attaques connues ; un modèle non supervisé, appris
   uniquement sur le trafic normal, repère les attaques **jamais vues** (zero-day).
3. **Temps réel et passage à l'échelle** : architecture en flux (Apache Kafka), analyse en quelques millisecondes par flux.
4. **L'analyste dans la boucle** : il confirme ou rejette chaque alerte ; ses retours sont enregistrés pour réentraîner le modèle.

### Architecture
Capteur réseau → **Kafka** (ingestion) → **moteur de détection** (Random Forest + Isolation Forest) →
**explication** (SHAP + texte) → **tableau de bord** (Streamlit) → retours de l'analyste → réentraînement.
""")
