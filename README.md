# XAI-Sentinel

**Intelligence artificielle et sécurité de l'information en Big Data : cas de la détection de cyberattaques en temps réel avec explication des alertes**

Plateforme qui analyse le trafic réseau en continu, détecte les cyberattaques (connues et inconnues) et **explique chaque alerte en français clair**, avec les actions à mener.

![Surveillance en direct](docs/capture_surveillance.png)

---

## 1. Valeur ajoutée

| Problème des systèmes de détection classiques | Ce qu'apporte XAI-Sentinel |
|---|---|
| L'IA est une « boîte noire » : l'analyste reçoit une alerte sans savoir pourquoi | **Explication de chaque alerte** (méthode SHAP) traduite en phrase claire : « port de destination 22 ; taille moyenne des paquets reçus : 45,89, bien en dessous de la normale (≈ 651) » |
| Les modèles supervisés ne reconnaissent que les attaques déjà vues | **Détection hybride** : un second modèle, appris uniquement sur le trafic normal, repère les attaques **jamais vues (zero-day)** |
| Trop d'alertes, pas de priorités | **Niveau de gravité** et **actions recommandées** pour chaque type d'attaque |
| Le modèle ne s'améliore pas avec l'expérience | **L'analyste dans la boucle** : il confirme ou rejette chaque alerte, ses retours sont enregistrés pour réentraîner le modèle |
| Analyse a posteriori sur des fichiers | **Temps réel** : architecture en flux (Apache Kafka), quelques millisecondes par flux |

## 2. Résultats (données de démonstration)

| Indicateur | Valeur |
|---|---|
| Exactitude (attaques connues) | 98,2 % |
| F1 macro | 94,9 % |
| Attaques inconnues détectées — modèle supervisé seul | 0 % |
| Attaques inconnues détectées — **plateforme hybride** | **100 %** |
| Fausses alertes sur le trafic normal | 2,0 % |
| Temps d'analyse (décision + explication) | ≈ 4 ms/flux en lot, ≈ 29 ms pour un flux isolé |

La classe « Infiltration » (exfiltration de données par une machine interne) est **volontairement retirée de l'entraînement** pour simuler une attaque zero-day.

> Ces chiffres sont obtenus sur des **données synthétiques** reproduisant les caractéristiques de CIC-IDS2017. Pour le rapport final, relancez l'entraînement sur le vrai jeu CIC-IDS2017 (voir §4) : les résultats seront plus réalistes, notamment pour les attaques web.

## 3. Architecture

```
Capteur réseau          Ingestion            Détection hybride                 Explication              Restitution
(CICFlowMeter, Zeek) →  Apache Kafka   →  Random Forest (attaques connues)  →  SHAP + texte français  →  Tableau de bord
                        topic              + Isolation Forest (inconnues)       + gravité + actions       Streamlit
                        network-flows                                                                         │
                                                  ▲                                                           │
                                                  └──────── réentraînement ◄── retours de l'analyste ◄───────┘
```

| Fichier | Rôle |
|---|---|
| `src/config.py` | Caractéristiques réseau, classes d'attaques, gravité, actions recommandées |
| `src/data.py` | Génération de données synthétiques **ou** chargement de CIC-IDS2017 |
| `src/train.py` | Entraînement des deux modèles + évaluation (rapports dans `reports/`) |
| `src/detector.py` | Moteur de détection hybride et génération des explications |
| `src/stream.py` | Sources temps réel : simulation ou Kafka |
| `src/producer.py` | Producteur Kafka (simule un capteur réseau) |
| `app.py` | Tableau de bord Streamlit |
| `docker-compose.yml` | Broker Kafka (optionnel) |

## 4. Installation et lancement

```bash
pip install -r requirements.txt
python src/data.py        # génère data/flows.csv (≈ 59 000 flux)
python src/train.py       # entraîne les modèles (≈ 20 s) et écrit reports/metriques.json
streamlit run app.py      # ouvre le tableau de bord sur http://localhost:8501
```

Dans le tableau de bord : cliquez sur **▶ Démarrer**, réglez le débit et la part d'attaques, puis choisissez une alerte dans **« Pourquoi cette alerte ? »**.

### Sans installation : Streamlit Community Cloud (recommandé pour la démonstration)
1. Créez un dépôt sur https://github.com et déposez-y tous les fichiers du projet (bouton « Add file → Upload files »).
2. Allez sur https://share.streamlit.io, connectez-vous avec GitHub, cliquez « Create app », choisissez le dépôt et le fichier `app.py`.
3. Au premier lancement, la plateforme génère les données et entraîne les modèles automatiquement (≈ 1 minute). Vous obtenez une adresse web à ouvrir depuis n'importe quel ordinateur.

### Avec le vrai jeu de données CIC-IDS2017
1. Téléchargez les fichiers CSV « MachineLearningCVE » sur https://www.unb.ca/cic/datasets/ids-2017.html
2. `python src/data.py --cic chemin/vers/MachineLearningCVE`
3. `python src/train.py`

### Mode Big Data avec Kafka
```bash
pip install kafka-python
docker compose up -d                 # démarre Kafka
python src/producer.py --rate 100    # publie 100 flux/s
streamlit run app.py                 # choisir la source « Kafka » dans la barre latérale
```

## 5. Pistes d'amélioration
- Spark Structured Streaming pour répartir l'analyse sur plusieurs machines
- Stockage des alertes dans Elasticsearch pour l'historique et la recherche
- Réentraînement automatique à partir de `reports/retours_analyste.csv`
- Explications des anomalies inconnues par SHAP sur l'Isolation Forest
