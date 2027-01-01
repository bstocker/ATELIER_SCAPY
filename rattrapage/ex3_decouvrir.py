"""Exercice 3 : découvrir les adresses IP et MAC du réseau.

Sur le nœud 1 :  python3 travail/ex3_decouvrir.py
"""
import sys

from scapy.all import ARP, Ether, srp

# Le réseau du laboratoire.
RESEAU = "10.0.45.0/24"


def construire(reseau):
    """Étape A. Renvoie une trame Ethernet envoyée à tout le monde, qui transporte une question ARP."""
    return Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=reseau)


def relever(reponses):
    """Étape B. Transforme les réponses en liste de couples (adresse IP, adresse MAC)."""
    releve = []
    for envoye, recu in reponses:
        releve.append((recu.psrc, recu.hwsrc))
    return releve


def scanner(reseau):
    """Déjà écrit : envoie la question et attend les réponses pendant 2 secondes."""
    if construire(reseau) is None:
        sys.exit("L'étape A n'est pas terminée : construire renvoie encore None. Écrivez la trame à la place de None, sur la ligne return.")
    reponses, _ = srp(construire(reseau), iface="eth0", timeout=2, verbose=0)
    if len(reponses) and not relever(reponses):
        sys.exit(f"{len(reponses)} réponses reçues, mais l'étape B n'est pas terminée : relever renvoie une liste vide.")
    return relever(reponses)


# Étape C. Combien d'adresses IP le script affiche-t-il ? Attendu : un nombre.
NOMBRE_ADRESSES = 3

# Étape D. L'adresse du nœud 1, 10.0.45.4, n'est pas dans la liste. Pourquoi ? Attendu : une phrase.
POURQUOI_PAS_NOEUD1 = "C'est lui qui pose la question : un poste ne se répond pas à lui-même."


if __name__ == "__main__":
    print(f"Adresses actives sur {RESEAU}")
    for ip, mac in scanner(RESEAU):
        print(f"  IP {ip:<12} MAC {mac}")
    print("Scan terminé.")
