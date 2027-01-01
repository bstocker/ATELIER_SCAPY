"""Exercice 5, livrable n° 2 : détecter une adresse MAC usurpée.

Sur le nœud 1 :  python3 travail/ex5_detecteur.py
"""
import json
import sys
from pathlib import Path

from ex3_decouvrir import RESEAU, scanner

# Étape C. Les MAC qui ont le droit de porter plusieurs adresses IP. Laissez l'ensemble vide pour ce laboratoire.
MAC_AUTORISEES = set()


def regrouper(releve):
    """Étape A. Range les adresses IP par MAC : {"02:42:...": ["10.0.45.5"], ...}. Une IP ne compte qu'une fois."""
    ip_par_mac = {}
    for ip, mac in releve:
        # À COMPLÉTER : remplacez pass par votre code.
        #   1. si cette MAC n'est pas encore dans ip_par_mac, créez-lui une liste vide
        #   2. si l'IP n'est pas déjà dans la liste de cette MAC, ajoutez-la
        pass
    return ip_par_mac


def suspectes(ip_par_mac, autorisees):
    """Étapes B et C. Ne garde que les MAC qui portent plusieurs IP, sauf celles de l'ensemble autorisees."""
    # À COMPLÉTER : sur la ligne return, remplacez {} par un dictionnaire de la même forme que ip_par_mac
    return {}


if __name__ == "__main__":
    releve = scanner(RESEAU)
    print(f"{len(releve)} réponses reçues sur {RESEAU}")
    if releve and not regrouper(releve):
        sys.exit("L'étape A n'est pas terminée : regrouper renvoie un dictionnaire vide.")
    if not suspectes({"exemple": ["10.0.45.98", "10.0.45.99"]}, set()):
        sys.exit("L'étape B n'est pas terminée : suspectes ne garde pas une MAC qui porte deux adresses IP.")
    alertes = suspectes(regrouper(releve), MAC_AUTORISEES)
    for mac, ips in alertes.items():
        print(f"  ALERTE : la MAC {mac} est utilisée par {', '.join(ips)}")
    if not alertes:
        print("  Aucune MAC en double.")
    rapport = Path(__file__).resolve().parent.parent / "livrables" / "alertes.json"
    rapport.write_text(json.dumps({"releve": releve, "alertes": alertes}, indent=2) + "\n", encoding="utf-8")
    print("Rapport écrit dans livrables/alertes.json")
