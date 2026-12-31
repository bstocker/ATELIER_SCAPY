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
    return IP(dst=cible) / TCP(dport=port, flags="S")


def interpreter(reponse):
    """Étape B. Renvoie "ouvert", "fermé" ou "filtré" selon la réponse reçue."""
    if reponse is None or not reponse.haslayer(TCP):
        return "filtré"
    if reponse[TCP].flags == 0x12:
        return "ouvert"
    return "fermé"


def scanner(cible, ports):
    """Déjà écrit : envoie un paquet par port et renvoie {port: état}."""
    if construire(cible, 80) is None:
        sys.exit("L'étape A n'est pas terminée : construire ne renvoie rien.")
    return {port: interpreter(sr1(construire(cible, port), timeout=1, verbose=0)) for port in ports}


# Étape C. Les ports ouverts du nœud 2. Exemple d'écriture : [21, 25]
OUVERTS_NOEUD2 = [22, 80]

# Étape D. Les ports ouverts du serveur DNS de Google, parmi 53, 80 et 443.
OUVERTS_GOOGLE = [53, 443]


if __name__ == "__main__":
    cible = sys.argv[1] if len(sys.argv) > 1 else CIBLE
    ports = [int(p) for p in sys.argv[2:]] or PORTS
    print(f"Scan des ports de {cible}")
    for port, etat in scanner(cible, ports).items():
        print(f"  port {port:<5} {etat}")
    print("Scan terminé.")
