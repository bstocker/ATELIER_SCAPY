"""Exercice 2 : scanner les ports d'un hôte.

Sur le nœud 1 :  python3 travail/ex2_scanner.py
Autre cible :    python3 travail/ex2_scanner.py ADRESSE PORT PORT PORT
"""
import os
import sys

from scapy.all import IP, TCP, conf, sr1

# L'adresse du nœud 2.
CIBLE = "10.0.45.5"
PORTS = [22, 80, 443, 8080]


def construire(cible, port):
    """Étape A. Renvoie un paquet IP / TCP vers ce port, avec le seul drapeau SYN."""
    # À COMPLÉTER : sur la ligne return, remplacez None par le paquet IP(...) / TCP(...)
    return None


def interpreter(reponse):
    """Étape B. Traduit la réponse reçue en un mot : "filtré", "ouvert" ou "fermé"."""
    # Cas 1, déjà écrit : pas de réponse, ou une réponse sans couche TCP
    if reponse is None or not reponse.haslayer(TCP):
        return "filtré"
    drapeaux = reponse[TCP].flags
    # Cas 2 : SYN-ACK (0x12), la machine accepte la connexion
    if drapeaux == 0x12:
        return "?"                      # À COMPLÉTER : remplacez le ? par le bon mot
    # Cas 3 : RST-ACK (0x14), la machine refuse la connexion
    # À COMPLÉTER : écrivez ce cas sur le modèle du cas 2


def scanner(cible, ports):
    """Déjà écrit : envoie un paquet par port et renvoie {port: état}."""
    if construire(cible, 80) is None:
        sys.exit("L'étape A n'est pas terminée : construire renvoie encore None. Écrivez le paquet à la place de None, sur la ligne return.")
    for drapeaux, cas in ((0x12, "cas 2"), (0x14, "cas 3")):
        if interpreter(IP() / TCP(flags=drapeaux)) in (None, "?"):
            sys.exit(f"L'étape B n'est pas terminée : complétez le {cas} dans interpreter.")
    return {port: interpreter(sr1(construire(cible, port), timeout=1, verbose=0)) for port in ports}


# Étape C. Les ports ouverts du nœud 2. Exemple d'écriture : [21, 25]
OUVERTS_NOEUD2 = []

# Étape D. Les ports ouverts du serveur DNS de Google, parmi 53, 80 et 443.
OUVERTS_GOOGLE = []


if __name__ == "__main__":
    cible = sys.argv[1] if len(sys.argv) > 1 else CIBLE
    ports = [int(p) for p in sys.argv[2:]] or PORTS
    if os.geteuid() != 0:
        sys.exit("Envoyer des trames demande les droits d'administrateur : ajoutez sudo devant la commande, ou passez sur le nœud 1.")
    if conf.route.route(cible, verbose=0)[0] == conf.loopback_name:
        sys.exit(f"{cible} est inaccessible d'ici : les nœuds n'ont pas Internet. Tapez exit, puis relancez avec sudo dans le Codespace.")
    print(f"Scan des ports de {cible}")
    for port, etat in scanner(cible, ports).items():
        print(f"  port {port:<5} {etat}")
    print("Scan terminé.")
