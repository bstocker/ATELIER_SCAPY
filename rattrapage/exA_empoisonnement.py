"""Parcours expert A : repérer un empoisonnement ARP dans une capture.

Dans le terminal du Codespace :  python3 travail/exA_empoisonnement.py
"""
from pathlib import Path

from scapy.all import ARP, rdpcap

CAPTURE = Path(__file__).resolve().parent.parent / "donnees" / "capture_arp.pcap"


def conflits(paquets):
    """Renvoie {adresse IP: ensemble des MAC} pour les IP annoncées par plusieurs MAC.

    Ne regardez que les réponses ARP : paquet[ARP].op vaut 2. L'IP annoncée est psrc, la MAC est hwsrc."""
    macs_par_ip = {}
    for p in paquets:
        if p.haslayer(ARP) and p[ARP].op == 2:
            macs_par_ip.setdefault(p[ARP].psrc, set()).add(p[ARP].hwsrc)
    return {ip: macs for ip, macs in macs_par_ip.items() if len(macs) > 1}


# L'adresse IP annoncée par deux MAC différentes dans la capture. Exemple d'écriture : "10.0.45.99"
IP_DISPUTEE = "10.0.45.1"

# La MAC du pirate : c'est celle qui arrive en second. Exemple d'écriture : "02:42:0a:00:2d:99"
MAC_PIRATE = "02:42:0a:00:2d:07"


if __name__ == "__main__":
    for ip, macs in conflits(rdpcap(str(CAPTURE))).items():
        print(f"ALERTE : {ip} est annoncée par {', '.join(sorted(macs))}")
