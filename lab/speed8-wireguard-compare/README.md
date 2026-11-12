# Comparateur WireGuard Speed8 — préparation LAB_ONLY

L'entrée publique `WindowsWireGuardListeningEngine` utilise une adresse `/32` et une route hôte vers le pair, détail accepté pour cette comparaison point à point. Il ne s'agit pas d'une configuration `/30`.

L'outil est compilé et ses contrôles testés sur fixtures ; il n'a pas été lancé sur les VM. Il n'exécute pas iperf3 et ne prouve aucune connexion. Il emploie le moteur WireGuardNT du dépôt, vérifie la DLL SDK 1.1 par SHA-256 et délègue son chargement sécurisé à `SecureWireGuardLibrary`. Chaque processus génère sa clé privée en mémoire sur sa propre machine via CSPRNG et pilote WireGuardNT, et n'exporte que sa clé publique. Un arrêt brutal du processus ne constitue pas une preuve de nettoyage.

Le lancement exige le rôle et UUID Hyper-V enregistrés, la carte Hyper-V de transport et son adresse, aucun autre adaptateur physique actif, aucune route IPv4 par défaut, aucun usage local de `10.254.88.0/30`, pas de processus `Speed8Peer` ou `iperf3`, et le port UDP 51888 libre au précontrôle. Les valeurs `198.18.10.1/.2`, `10.254.88.1/.2`, et port 51888 sont figées ; aucune route par défaut ou DNS n'est configuré. Un mutex local limite une instance ; durée totale bornée de 60 à 900 secondes, y compris l'échange de clés. L'arrêt normal ou expiration appelle le retour arrière de l'API native et signale `cleaned` uniquement après succès. L'exclusivité du port et l'absence d'autre trafic restent à vérifier pendant la mesure.

Pour une tâche SYSTEM non interactive, avec le dossier et ses parents protégés contre l'écriture non privilégiée, utiliser sur chaque VM :

```powershell
Speed8WireGuardCompare.exe LAB_ONLY_HOST_ROUTE 'C:\chemin-protege\wireguard.dll' 600 --peer-file 'C:\LAB_ONLY\speed8-tunnel-20261112\peer-public.txt'
```

Le dossier de `peer-public.txt` reçoit `public.json` avec la propriété `public_key` ; recopier **uniquement cette valeur publique** dans `peer-public.txt` de l'autre VM, de préférence par écriture temporaire puis renommage atomique. Les trois fichiers `public.json`, `peer-public.txt` et `stop.marker` doivent être absents au démarrage : le programme refuse les restes d'une campagne précédente. Créer `stop.marker` dans ce dossier demande l'arrêt et la libération de la session ; l'expiration produit également l'arrêt. En mode interactif, omettre `--peer-file` et saisir la clé publique du pair sur l'entrée standard.

Attendre `started`, puis une observation `Negotiated=true` et des compteurs avant toute mesure. Exécuter les mêmes binaires iperf3 3.22 et protocole de mesures sur les deux VM ; rapporter `/32`, les contraintes CPU/vCPU, l'échauffement et l'absence d'autre trafic. Après arrêt, attendre `cleaned` et vérifier indépendamment l'absence d'adaptateur, d'adresses et de routes du lot. Une terminaison forcée ou une erreur de retour arrière exige une vérification manuelle, sans suppression globale.
