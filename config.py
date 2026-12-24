"""Configuration commune de la plateforme XAI-Sentinel."""
from pathlib import Path

_HERE = Path(__file__).resolve().parent
# Fonctionne que les fichiers soient dans src/ ou tous à la racine du dépôt
ROOT = _HERE if (_HERE / "app.py").exists() else _HERE.parent
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
for d in (DATA_DIR, MODELS_DIR, REPORTS_DIR):
    d.mkdir(exist_ok=True)

# Caractéristiques de flux réseau (sous-ensemble du jeu CIC-IDS2017).
# clé interne -> (nom de colonne CIC-IDS2017, libellé lisible en français)
FEATURES = {
    "flow_duration":      ("Flow Duration",               "durée du flux (µs)"),
    "fwd_packets":        ("Total Fwd Packets",           "nombre de paquets envoyés"),
    "bwd_packets":        ("Total Backward Packets",      "nombre de paquets reçus"),
    "fwd_bytes":          ("Total Length of Fwd Packets", "volume envoyé (octets)"),
    "bwd_bytes":          ("Total Length of Bwd Packets", "volume reçu (octets)"),
    "flow_bytes_s":       ("Flow Bytes/s",                "débit (octets/s)"),
    "flow_packets_s":     ("Flow Packets/s",              "paquets par seconde"),
    "fwd_pkt_len_mean":   ("Fwd Packet Length Mean",      "taille moyenne des paquets envoyés"),
    "bwd_pkt_len_mean":   ("Bwd Packet Length Mean",      "taille moyenne des paquets reçus"),
    "flow_iat_mean":      ("Flow IAT Mean",               "délai moyen entre paquets (µs)"),
    "syn_flag_count":     ("SYN Flag Count",              "drapeaux SYN"),
    "ack_flag_count":     ("ACK Flag Count",              "drapeaux ACK"),
    "rst_flag_count":     ("RST Flag Count",              "drapeaux RST"),
    "psh_flag_count":     ("PSH Flag Count",              "drapeaux PSH"),
    "dst_port":           ("Destination Port",            "port de destination"),
    "init_win_fwd":       ("Init_Win_bytes_forward",      "fenêtre TCP initiale"),
    "avg_packet_size":    ("Average Packet Size",         "taille moyenne des paquets"),
}
FEATURE_NAMES = list(FEATURES)
LABEL_FR = {k: v[1] for k, v in FEATURES.items()}

BENIGN = "BENIGN"
# Classes connues du modèle supervisé.
KNOWN_CLASSES = [BENIGN, "DDoS", "PortScan", "BruteForce", "WebAttack", "Botnet"]
# Classe volontairement absente de l'entraînement : sert à tester la détection d'attaques inconnues.
ZERO_DAY_CLASS = "Infiltration"
UNKNOWN_LABEL = "Anomalie inconnue"

ATTACK_INFO = {
    "DDoS": {
        "nom": "Déni de service distribué (DDoS)",
        "gravite": "Critique",
        "actions": ["Activer la limitation de débit sur le pare-feu",
                    "Bloquer ou rediriger les adresses sources vers un service anti-DDoS",
                    "Prévenir l'équipe réseau"],
    },
    "PortScan": {
        "nom": "Balayage de ports (reconnaissance)",
        "gravite": "Moyenne",
        "actions": ["Bloquer temporairement l'adresse source",
                    "Vérifier quels ports sont exposés inutilement",
                    "Surveiller cette source : un scan précède souvent une attaque"],
    },
    "BruteForce": {
        "nom": "Attaque par force brute (SSH/FTP)",
        "gravite": "Élevée",
        "actions": ["Bloquer l'adresse source (ex. fail2ban)",
                    "Vérifier les comptes ciblés et forcer le changement de mot de passe",
                    "Activer l'authentification à deux facteurs"],
    },
    "WebAttack": {
        "nom": "Attaque web (injection SQL, XSS)",
        "gravite": "Élevée",
        "actions": ["Analyser les journaux du serveur web",
                    "Activer ou renforcer le pare-feu applicatif (WAF)",
                    "Vérifier la validation des entrées de l'application"],
    },
    "Botnet": {
        "nom": "Machine infectée (botnet)",
        "gravite": "Critique",
        "actions": ["Isoler la machine interne du réseau",
                    "Lancer une analyse antivirus complète",
                    "Bloquer le serveur de commande contacté"],
    },
    UNKNOWN_LABEL: {
        "nom": "Comportement anormal inconnu (attaque zero-day possible)",
        "gravite": "Élevée",
        "actions": ["Transmettre à un analyste pour investigation manuelle",
                    "Capturer le trafic de cette machine",
                    "Si confirmé, étiqueter l'exemple pour réentraîner le modèle"],
    },
}

RANDOM_STATE = 42
