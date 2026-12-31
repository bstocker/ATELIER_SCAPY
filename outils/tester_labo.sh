#!/usr/bin/env bash
# make tester, seconde partie : rejoue les solutions dans le vrai laboratoire, avec de vraies trames.
# Attention : remet le laboratoire à neuf.
cd "$(dirname "$0")/.." || exit 1
export PYTHONDONTWRITEBYTECODE=1
rates=0
controle() { if [ "$1" = 0 ]; then echo "  ✓ $2"; else echo "  ✗ $2"; rates=$((rates + 1)); fi; }
sur() { ip netns exec "noeud$1" "${@:2}" 2>/dev/null; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/livrables"; cp -r rattrapage "$T/travail"
echo; echo "Dans le laboratoire"
bash outils/labo.sh labo >/dev/null; controle $? "make labo crée le réseau"
sleep 1
s=$(sur 1 python3 "$T/travail/ex2_scanner.py")
echo "$s" | grep -Eq "22 +ouvert" && echo "$s" | grep -Eq "80 +ouvert" && echo "$s" | grep -Eq "443 +fermé"; controle $? "exercice 2 : 22 et 80 ouverts, 443 fermé"
echo "$s" | grep -Eq "8080 +filtré"; controle $? "exercice 2 : 8080 filtré"
[ "$(sur 1 python3 "$T/travail/ex3_decouvrir.py" | grep -c "  IP ")" = 3 ]; controle $? "exercice 3 : trois adresses"
sur 1 python3 "$T/travail/ex5_detecteur.py" | grep -q "Aucune MAC en double"; controle $? "exercice 5 : pas d'alerte avant l'attaque"
bash outils/labo.sh pirate >/dev/null; controle $? "make pirate branche le nœud 4"
sur 4 ip link set dev eth0 down && sur 4 ip link set dev eth0 address 02:42:0a:00:2d:06 && sur 4 ip link set dev eth0 up; controle $? "exercice 4 : la MAC du nœud 4 change"
sleep 1
sur 1 python3 "$T/travail/ex5_detecteur.py" | grep -q "ALERTE : la MAC 02:42:0a:00:2d:06 est utilisée par 10.0.45.6, 10.0.45.7\|10.0.45.7, 10.0.45.6"; controle $? "exercice 5 : l'usurpation est détectée"
bash outils/labo.sh labo >/dev/null; controle $? "make labo remet le réseau à neuf"
[ "$rates" = 0 ] && echo && echo "Le laboratoire fonctionne." || { echo; echo "$rates contrôle(s) en échec."; exit 1; }
