"""La liste des exercices de la séance 2 et ce que `make check` contrôle.

Un message d'erreur dit où regarder, il ne donne jamais la réponse. Les phrases sont exigées, le formateur les juge.
Les contrôles n'envoient aucune trame : ils donnent de fausses réponses aux fonctions de l'étudiant."""
from __future__ import annotations

import logging
import re
import sys
import types

from contexte import DONNEES, TRAVAIL, FichierIllisible, lire_yaml, liste, mot, vide

logging.getLogger("scapy").setLevel(logging.ERROR)
from scapy.all import ARP, ICMP, IP, TCP, Ether, rdpcap  # noqa: E402

sys.path.insert(0, str(TRAVAIL))   # l'exercice 5 importe l'exercice 3
MAC = lambda fin: f"02:42:0a:00:2d:{fin:02x}"
EST_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def travail(n) -> dict:
    return lire_yaml(TRAVAIL / EXERCICES[n][0])


def charger(n) -> types.ModuleType:
    """Exécute le script de l'étudiant comme un module. Une erreur de syntaxe donne un message clair."""
    chemin = TRAVAIL / EXERCICES[n][0]
    sys.modules.pop("ex3_decouvrir", None)
    m = types.ModuleType(chemin.stem)
    m.__file__ = str(chemin)
    try:
        exec(compile(chemin.read_text(encoding="utf-8"), chemin.name, "exec"), m.__dict__)
    except SyntaxError as e:
        raise FichierIllisible(f"travail/{chemin.name} n'est pas lisible (ligne {e.lineno}) : {e.msg}.") from e
    except Exception as e:
        raise FichierIllisible(f"travail/{chemin.name} s'arrête avant la fin : {type(e).__name__}, {e}") from e
    return m


def appel(r, m, nom: str, *args):
    """Appelle une fonction de l'étudiant. Une exception devient un message, pas une trace."""
    f = getattr(m, nom, None)
    if not callable(f):
        r.err(f"La fonction {nom} a disparu du fichier. make zero la remet.")
        return None
    try:
        return f(*args)
    except Exception as e:
        r.err(f"{nom} s'arrête sur une erreur : {type(e).__name__}, {e}")
        return None


def ex1(r) -> None:
    d = travail(1)
    ip, mac = str(d.get("ip_noeud2")).strip(), mot(d.get("mac_noeud2"))
    attendu = mac == MAC(5) if ip == "10.0.45.5" else bool(EST_MAC.fullmatch(mac))
    r.verifie([mot(c) for c in liste(d.get("couches"))] == ["ethernet", "ip", "icmp"], "Q1 : relisez trame.show(). Les trois titres sont entre ### [ et ] ###, dans cet ordre.")
    r.verifie(attendu, "Q2 : dans reponse.show(), prenez la ligne « src » de la couche Ethernet, pas « dst ».")
    r.verifie(mot(d.get("type_icmp")) == "echo-reply", "Q3 : prenez la ligne « type » de la couche ICMP, dans la réponse et non dans la trame envoyée.")
    r.verifie(mot(d.get("protocole")) == "arp", "Q4 : ce protocole demande « qui possède cette adresse IP ? ». Il est dans la diapositive de vocabulaire.")
    r.info("Une trame est un empilement : chaque couche transporte la suivante.")


def ex2(r) -> None:
    m = charger(2)
    p = appel(r, m, "construire", "10.0.45.5", 443)
    if p is None or not hasattr(p, "haslayer"):
        r.err("Étape A : construire doit renvoyer un paquet, de la forme IP(...) / TCP(...).")
    else:
        bon = p.haslayer(IP) and p.haslayer(TCP)
        r.verifie(bon, "Étape A : le paquet doit avoir une couche IP et une couche TCP.")
        if bon:
            r.verifie(p[IP].dst == "10.0.45.5", "Étape A : l'adresse de destination (dst) doit être le paramètre cible.")
            r.verifie(p[TCP].dport == 443, "Étape A : le port de destination (dport) doit être le paramètre port.")
            r.verifie(p[TCP].flags == "S", "Étape A : le paquet doit porter le seul drapeau SYN, noté \"S\".")
    base = IP(src="10.0.45.5", dst="10.0.45.4")
    for reponse, voulu, cas in ((None, "filtre", "sans réponse"), (base / TCP(flags="SA"), "ouvert", "avec SYN-ACK"),
                                (base / TCP(flags="RA"), "ferme", "avec RST-ACK"), (base / ICMP(type=3), "filtre", "avec une réponse sans couche TCP")):
        r.verifie(mot(appel(r, m, "interpreter", reponse)) == voulu, f"Étape B : {cas}, interpreter ne renvoie pas le bon mot.")
    noeud2, google = set(getattr(m, "OUVERTS_NOEUD2", [])), set(getattr(m, "OUVERTS_GOOGLE", []))
    r.verifie(noeud2 == {22, 80} or (getattr(m, "CIBLE", "") != "10.0.45.5" and noeud2), "Étape C : notez dans OUVERTS_NOEUD2 les ports affichés « ouvert » pour le nœud 2.")
    r.verifie(443 in google and google <= {53, 80, 443}, "Étape D : lancez le scan de 8.8.8.8 depuis le terminal du Codespace, puis notez les ports ouverts dans OUVERTS_GOOGLE.")
    r.info("Un port fermé répond non. Un port filtré ne répond pas.")


def reponses(*couples):
    """De fausses réponses ARP, dans la forme que renvoie srp."""
    return [(Ether() / ARP(pdst=ip), Ether(src=mac) / ARP(op=2, psrc=ip, hwsrc=mac)) for ip, mac in couples]


def ex3(r) -> None:
    m = charger(3)
    t = appel(r, m, "construire", "10.0.45.0/24")
    if t is None or not hasattr(t, "haslayer") or not (t.haslayer(Ether) and t.haslayer(ARP)):
        r.err("Étape A : construire doit renvoyer Ether(...) / ARP(...).")
    else:
        r.verifie(t[Ether].dst == "ff:ff:ff:ff:ff:ff", "Étape A : la trame doit partir vers tout le monde, l'adresse MAC ff:ff:ff:ff:ff:ff.")
        r.verifie(str(t[ARP].pdst) in ("10.0.45.0/24", "Net(\"10.0.45.0/24\")") or "10.0.45.0/24" in repr(t[ARP].fields.get("pdst")), "Étape A : ARP doit demander le paramètre reseau, dans pdst.")
    couples = [("10.0.45.5", MAC(5)), ("10.0.45.6", MAC(6))]
    rendu = appel(r, m, "relever", reponses(*couples))
    r.verifie([tuple(c) for c in rendu or []] == couples, "Étape B : relever doit renvoyer un couple (IP, MAC) par réponse. Exemple : [(\"10.0.45.5\", \"02:42:...\")].")
    n = getattr(m, "NOMBRE_ADRESSES", 0)
    r.verifie(n == 3 or (getattr(m, "RESEAU", "") != "10.0.45.0/24" and n), "Étape C : lancez le script sur le nœud 1 et comptez les lignes « IP ». Le nœud 4 ne doit pas encore être branché.")
    r.verifie(not vide(getattr(m, "POURQUOI_PAS_NOEUD1", "")), "Étape D : ajoutez votre explication, en une phrase.")
    r.info("Une question ARP part à tout le monde, et chacun répond pour lui-même.")


def ex4(r) -> None:
    d = travail(4)
    avant, apres, ips = mot(d.get("mac_avant")), mot(d.get("mac_apres")), {str(i).strip() for i in liste(d.get("ip_en_double"))}
    if ips and not any(i.startswith("10.0.45.") for i in ips):      # atelier fait sur lab-boris.fr : autres adresses
        r.verifie(bool(EST_MAC.fullmatch(avant)), "Q1 : recopiez l'adresse MAC de départ du nœud 4.")
        r.verifie(bool(EST_MAC.fullmatch(apres)) and apres != avant, "Q2 : la MAC d'arrivée doit être celle du nœud 3, différente de celle de départ.")
        r.verifie(len(ips) == 2, "Q3 : écrivez les deux adresses IP qui affichent la même MAC.")
    else:
        r.verifie(avant == MAC(7), "Q1 : c'est la valeur après « link/ether », avant votre modification. Pour la revoir : make labo, puis make pirate.")
        r.verifie(apres == MAC(6), "Q2 : le nœud 4 doit porter la même MAC que le nœud 3. Refaites les étapes 3 à 6.")
        r.verifie(ips == {"10.0.45.6", "10.0.45.7"}, "Q3 : relancez l'exercice 3 sur le nœud 1, puis cherchez deux lignes avec la même MAC.")
    r.verifie(mot(d.get("script_a_prevenu")) == "non", "Q4 : le script a-t-il écrit un avertissement, ou avez-vous dû comparer les lignes vous-même ?")
    r.info("Une adresse MAC se change en trois commandes : elle ne prouve pas une identité.")


def ex5(r) -> None:
    m = charger(5)
    releve = [("10.0.45.1", MAC(1)), ("10.0.45.5", MAC(5)), ("10.0.45.6", MAC(6)), ("10.0.45.7", MAC(6)), ("10.0.45.5", MAC(5))]
    g = appel(r, m, "regrouper", releve)
    g = {k: list(v) for k, v in g.items()} if isinstance(g, dict) else {}
    r.verifie(set(g) == {MAC(1), MAC(5), MAC(6)} and sorted(g[MAC(6)]) == ["10.0.45.6", "10.0.45.7"], "Étape A : regrouper doit donner, pour chaque MAC, la liste de ses adresses IP.")
    if g:
        r.verifie(g.get(MAC(5)) == ["10.0.45.5"], "Étape A : une machine qui répond deux fois ne doit compter qu'une fois. Testez si l'IP est déjà dans la liste.")
    exemple = {MAC(1): ["10.0.45.1", "10.0.45.2"], MAC(5): ["10.0.45.5"], MAC(6): ["10.0.45.6", "10.0.45.7"]}
    s = appel(r, m, "suspectes", exemple, set())
    r.verifie(isinstance(s, dict) and set(s) == {MAC(1), MAC(6)}, "Étape B : suspectes ne doit garder que les MAC qui portent plus d'une IP.")
    s = appel(r, m, "suspectes", exemple, {MAC(1)})
    r.verifie(isinstance(s, dict) and set(s) == {MAC(6)}, "Étape C : une MAC présente dans autorisees ne doit pas déclencher d'alerte.")
    r.info("Votre détecteur prévient tout seul. Il ne dit pas encore lequel des deux postes est le pirate.")


def exA(r) -> None:
    m = charger("A")
    normal = [Ether() / ARP(op=2, psrc="10.0.45.5", hwsrc=MAC(5))] * 2 + [Ether() / ARP(op=1, psrc="10.0.45.5", hwsrc=MAC(9)), Ether() / IP()]
    r.verifie(appel(r, m, "conflits", normal) == {}, "conflits doit ignorer les questions ARP (op = 1), les paquets sans ARP et les réponses répétées.")
    c = appel(r, m, "conflits", rdpcap(str(DONNEES / "capture_arp.pcap")))
    r.verifie(isinstance(c, dict) and {k: set(v) for k, v in c.items()} == {"10.0.45.1": {MAC(1), MAC(7)}}, "conflits ne trouve pas la bonne adresse dans la capture.")
    r.verifie(getattr(m, "IP_DISPUTEE", "") == "10.0.45.1", "IP_DISPUTEE : c'est l'adresse qu'affiche votre script.")
    r.verifie(mot(getattr(m, "MAC_PIRATE", "")) == MAC(7), "MAC_PIRATE : dans la capture, laquelle des deux MAC annonce aussi une autre adresse IP ?")
    r.info("Le pirate se fait passer pour la passerelle : le trafic d'un poste passe par lui.")


EXERCICES = {
    1: ("ex1_trame.yaml", "Construire une trame", ex1),
    2: ("ex2_scanner.py", "Scanner les ports d'un hôte", ex2),
    3: ("ex3_decouvrir.py", "Découvrir le réseau", ex3),
    4: ("ex4_usurper.yaml", "Usurper une adresse MAC", ex4),
    5: ("ex5_detecteur.py", "Détecter l'usurpation", ex5),
    "A": ("exA_empoisonnement.py", "Expert : empoisonnement ARP", exA),
}
