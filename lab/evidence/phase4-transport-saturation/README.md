# Rafale transport — LAB_ONLY

Banc debug dans un namespace réseau Linux éphémère sur `lo`, sans perte induite : 10 000 trames de 1 518 octets dans chaque mode, sans attente d'une réponse applicative. `environment.txt`, `build.txt`, `results.txt` et `resources.txt` conservent l'environnement et les résultats. L'envoi DATAGRAM est synchrone et peut remplir la file avant que la tâche réceptrice s'exécute ; le retour d'envoi accepté ne prouve pas la livraison. La réception DATAGRAM s'arrête après une seconde sans trame et les trames ont le même contenu : le total n'est pas une preuve d'unicité. L'essai Streams peut être freiné par le contrôle de flux. Ce scénario local de saturation des files n'est ni une mesure de bande passante inter-VM ni une comparaison équitable de capacité.

Reproduction : `bash lab/linux/benchmark-transport-saturation.sh <repertoire>`, avec cargo, `/usr/bin/time`, `ip`, `unshare` et les privilèges nécessaires au namespace.
