"""Exercice 2 : scanner les ports d'un hôte.

Sur le nœud 1 :  python3 travail/ex2_scanner.py
Autre cible :    python3 travail/ex2_scanner.py ADRESSE PORT PORT PORT
"""
import sys

from scapy.all import IP, TCP, sr1

# L'adresse du nœud 2. Ne la changez que si vous travaillez sur lab-boris.fr.
CIBLE = "10.0.45.5"
PORTS = [22, 80, 443, 8080]


def construire(cible, port):
    """Étape A. Renvoie un paquet IP / TCP vers ce port, avec le seul drapeau SYN."""
    # À COMPLÉTER : remplacez None par le paquet
    return None


def interpreter(reponse):
    """Étape B. Renvoie "ouvert", "fermé" ou "filtré" selon la réponse reçue."""
    # À COMPLÉTER : trois cas
    #   - aucune réponse (None), ou une réponse sans couche TCP   -> "filtré"
    #   - drapeaux SYN-ACK, soit 0x12                             -> "ouvert"
    #   - drapeaux RST-ACK, soit 0x14                             -> "fermé"
    return None


def scanner(cible, ports):
    """Déjà écrit : envoie un paquet par port et renvoie {port: état}."""
    if construire(cible, 80) is None:
        sys.exit("L'étape A n'est pas terminée : construire ne renvoie rien.")
    return {port: interpreter(sr1(construire(cible, port), timeout=1, verbose=0)) for port in ports}


# Étape C. Les ports ouverts du nœud 2. Exemple d'écriture : [21, 25]
OUVERTS_NOEUD2 = []

# Étape D. Les ports ouverts du serveur DNS de Google, parmi 53, 80 et 443.
OUVERTS_GOOGLE = []


if __name__ == "__main__":
    cible = sys.argv[1] if len(sys.argv) > 1 else CIBLE
    ports = [int(p) for p in sys.argv[2:]] or PORTS
    print(f"Scan des ports de {cible}")
    for port, etat in scanner(cible, ports).items():
        print(f"  port {port:<5} {etat}")
    print("Scan terminé.")
