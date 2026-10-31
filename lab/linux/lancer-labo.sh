#!/bin/sh
# LAB_ONLY : trois namespaces réseau éphémères dans une seule distribution Linux.
set -eu
if [ "$#" -ne 2 ]; then
    echo 'Usage : lancer-labo.sh BINAIRE_SERVEUR BINAIRE_TAP' >&2
    exit 2
fi
directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
fixture=$(python3 "$directory/generer-identites-lab.py")
case "$fixture" in
    /tmp/kvplab-*) ;;
    *) echo 'Chemin de secrets non autorisé' >&2; exit 2 ;;
esac
trap 'case "$fixture" in /tmp/kvplab-*) rm -rf -- "$fixture";; esac' EXIT
python3 "$directory/executer-labo-isole.py" --server "$1" --tap "$2" --fixture "$fixture"
