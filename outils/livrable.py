#!/usr/bin/env python3
"""make livrable : vérifie les exercices 3 et 5, puis écrit livrables/bilan.md à partir de votre dernier rapport."""
from __future__ import annotations

import json
import sys

import verifier
from contexte import LIVRABLES
from exercices import EXERCICES


def main() -> int:
    a_finir = [n for n in (3, 5) if not verifier.lancer(n).ok]
    for n in a_finir:
        print(f"L'exercice {n} n'est pas terminé. Tapez make check EX={n}, ou make rattrapage EX={n}")
    if a_finir:
        return 1
    rapport = LIVRABLES / "alertes.json"
    if not rapport.exists():
        print("Il manque le rapport du détecteur. Sur le nœud 1, lancez : python3 travail/ex5_detecteur.py")
        return 1
    d = json.loads(rapport.read_text(encoding="utf-8"))
    alertes = [f"- La MAC `{mac}` est utilisée par {', '.join(ips)}" for mac, ips in d["alertes"].items()]
    if not alertes:
        print("Attention : votre dernier scan n'a trouvé aucune usurpation. Refaites l'exercice 4, puis relancez le détecteur.")
        alertes = ["- Aucune MAC en double au dernier scan."]
    etats = [f"| {n} | {EXERCICES[n][1]} | {'réussi' if verifier.lancer(n).ok else 'à finir'} |" for n in EXERCICES]
    bilan = LIVRABLES / "bilan.md"
    bilan.unlink(missing_ok=True)
    bilan.write_text("\n".join([
        "# Bilan de la séance 2", "", "Livrable n° 2 : `travail/ex5_detecteur.py`, le détecteur d'adresses MAC usurpées.", "",
        "| N° | Exercice | État |", "|---|---|---|", *etats, "", "## Le dernier scan", "",
        "| Adresse IP | Adresse MAC |", "|---|---|", *[f"| {ip} | `{mac}` |" for ip, mac in d["releve"]], "",
        "## Alertes", "", *alertes]) + "\n", encoding="utf-8")
    print("Bilan écrit dans livrables/bilan.md. Pensez à envoyer votre travail sur GitHub.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
