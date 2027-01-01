"""Exercice 3 : découvrir les adresses IP et MAC du réseau.

Sur le nœud 1 :  python3 travail/ex3_decouvrir.py
"""
import sys

from scapy.all import ARP, Ether, srp

# Le réseau du laboratoire.
RESEAU = "10.0.45.0/24"


def construire(reseau):
    """Étape A. Renvoie une trame Ethernet envoyée à tout le monde, qui transporte une question ARP."""
    # À COMPLÉTER : sur la ligne return, remplacez None par la trame Ether(dst=...) / ARP(pdst=...)
    return None


def relever(reponses):
    """Étape B. Transforme les réponses en liste de couples (adresse IP, adresse MAC)."""
    releve = []
    for envoye, recu in reponses:
        # À COMPLÉTER : remplacez pass par la ligne qui ajoute à releve le couple (recu.psrc, recu.hwsrc)
        pass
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
NOMBRE_ADRESSES = 0

# Étape D. L'adresse du nœud 1, 10.0.45.4, n'est pas dans la liste. Pourquoi ? Attendu : une phrase.
POURQUOI_PAS_NOEUD1 = ""


if __name__ == "__main__":
    print(f"Adresses actives sur {RESEAU}")
    for ip, mac in scanner(RESEAU):
        print(f"  IP {ip:<12} MAC {mac}")
    print("Scan terminé.")
