#!/usr/bin/env bash
# Le laboratoire : un petit réseau virtuel, dans votre Codespace, sans accès à Internet.
#   noeud1 10.0.45.4   noeud2 10.0.45.5   noeud3 10.0.45.6   noeud4 10.0.45.7   passerelle 10.0.45.1
# Chaque nœud est un « espace réseau » Linux (ip netns) : il a sa carte eth0, sa MAC et son adresse IP.
set -Eeuo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
RACINE=$(dirname "$ICI")
trap 'echo "Le laboratoire a échoué à la ligne $LINENO : $BASH_COMMAND"' ERR

existe() { ip netns list 2>/dev/null | grep -qw "$1"; }

ajouter() {   # ajouter 1  ->  noeud1, 10.0.45.4, 02:42:0a:00:2d:04
  local n=$1 h=$(( $1 + 3 ))
  ip netns add "noeud$n"
  # Le câble est créé dans le commutateur, puis une extrémité part dans le nœud et y prend le nom eth0.
  # Créé directement sous ce nom, il entrerait en conflit avec la carte eth0 du Codespace.
  ip -n commutateur link add "port$n" type veth peer name "cable$n"
  ip -n commutateur link set "cable$n" netns "noeud$n"
  ip -n "noeud$n" link set "cable$n" name eth0
  ip -n "noeud$n" link set lo up
  ip netns exec "noeud$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true
  ip -n "noeud$n" link set eth0 address "02:42:0a:00:2d:0$h"
  ip -n "noeud$n" addr add "10.0.45.$h/24" dev eth0
  ip -n "noeud$n" link set eth0 up
  ip -n commutateur link set "port$n" master br0 up
}

detruire() {
  for ns in noeud1 noeud2 noeud3 noeud4 commutateur; do
    if existe "$ns"; then
      ip netns pids "$ns" | xargs -r kill 2>/dev/null || true
      ip netns del "$ns"
    fi
  done
}

labo() {
  detruire
  if ! ip netns add commutateur 2>/dev/null; then
    echo "Impossible de créer le réseau ici. Ouvrez l'atelier dans un Codespace, ou utilisez lab-boris.fr (fin du README)."
    exit 1
  fi
  ip netns exec commutateur sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true
  ip -n commutateur link add br0 address 02:42:0a:00:2d:01 type bridge
  ip -n commutateur addr add 10.0.45.1/24 dev br0
  ip -n commutateur link set br0 up
  for n in 1 2 3; do ajouter "$n"; done
  # Le nœud 2 est le serveur : ports 22 et 80 ouverts, 443 fermé, 8080 muet.
  ip netns exec noeud2 setsid python3 -I "$ICI/services.py" >/dev/null 2>&1 </dev/null &
  ip netns exec noeud2 nft -f - <<'R' 2>/dev/null || echo "(le port 8080 du nœud 2 sera fermé au lieu d'être filtré)"
table ip filtre {
  chain entree { type filter hook input priority 0; tcp dport 8080 drop; }
}
R
  echo "Laboratoire prêt : réseau 10.0.45.0/24"
  echo "  noeud1  10.0.45.4   votre poste"
  echo "  noeud2  10.0.45.5   le serveur"
  echo "  noeud3  10.0.45.6   le poste de la comptabilité"
  echo "Pour entrer sur le nœud 1 : make noeud N=1"
}

case "${1:-}" in
  labo) labo ;;
  pirate)
    existe commutateur || { echo "Le laboratoire n'existe pas encore : tapez make labo"; exit 1; }
    if existe noeud4; then echo "Le nœud 4 est déjà branché. Pour repartir de zéro : make labo, puis make pirate"; exit 0; fi
    ajouter 4
    echo "Le nœud 4 vient de se brancher : 10.0.45.7. Pour y entrer : make noeud N=4" ;;
  noeud)
    n=${2:-1}
    if ! existe "noeud$n"; then
      if [ "$n" = 4 ] && existe commutateur; then echo "Le nœud 4 n'est pas encore branché : tapez make pirate"
      else echo "Le nœud $n n'existe pas. Tapez d'abord make labo, puis choisissez N=1, 2 ou 3."; fi
      exit 1
    fi
    cd "$RACINE"
    NOEUD=$n exec ip netns exec "noeud$n" bash --rcfile "$ICI/noeud.rc" -i ;;
  *) echo "Usage : labo.sh labo | pirate | noeud N"; exit 1 ;;
esac
