"""Producteur Kafka : publie des flux réseau dans le topic « network-flows ».

En production, ce rôle est tenu par un capteur réseau (ex. CICFlowMeter, Zeek) qui
transforme le trafic capturé en flux. Ici on rejoue le jeu de données.

Usage :  docker compose up -d   puis   python src/producer.py --rate 50
"""
import argparse
import json
import time

from kafka import KafkaProducer

from config import DATA_DIR
from stream import SimulatedStream
import pandas as pd


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rate", type=int, default=50, help="flux par seconde")
    p.add_argument("--attack-ratio", type=float, default=0.15)
    p.add_argument("--servers", default="localhost:9092")
    a = p.parse_args()
    producer = KafkaProducer(bootstrap_servers=a.servers,
                             value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"))
    sim = SimulatedStream(pd.read_csv(DATA_DIR / "flows.csv"))
    print(f"Publication de {a.rate} flux/s dans « network-flows » (Ctrl+C pour arrêter)")
    while True:
        for rec in sim.next_batch(a.rate, a.attack_ratio).drop(columns="timestamp").to_dict("records"):
            producer.send("network-flows", rec)
        producer.flush()
        time.sleep(1)


if __name__ == "__main__":
    main()
