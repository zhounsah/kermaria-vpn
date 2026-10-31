# Suppression administrative de hub — LAB_ONLY

La console et l'API transmettent une commande authentifiée au moteur local. Le rôle administrateur, l'organisation imposée par l'instance, le jeton de commande distinct, le motif et la clé d'idempotence sont obligatoires. Sous le verrou moteur, seule la suppression d'un hub créé par le journal administratif et sans port est acceptée. Les hubs de politique signée ne sont pas administrables par ce chemin. Aucun bridge physique n'est ciblable.

Le journal v1 conserve ses anciennes entrées de création et accepte `hub.delete`. La clé engage l'action et les paramètres ; une reprise identique accuse réception du résultat historique, sans promettre que l'état n'a pas évolué entre-temps. En cas de réponse perdue, conserver la même clé et les mêmes champs. L'entrée est synchronisée avant la modification mémoire ; au redémarrage, le journal est rejoué. En cas d'échec d'application, le contrôle refuse les commandes jusqu'à reprise. Le journal local n'est pas protégé contre un administrateur privilégié qui le réécrit ou le restaure ; ni stockage Windows, ni réplication ne sont développés.

Les changements de ports et d'ACL exigent une politique Ed25519 vérifiée et une révision monotone : aucune commande directe n'est proposée. La déconnexion administrative reste non développée, faute d'identifiant de génération empêchant une ancienne commande de viser une nouvelle session. Les compteurs de trafic ne sont pas fournis par cette évolution. Aucune validation de production, Windows Server ou environnement HOME.BZH n'est revendiquée.

La [preuve navigateur intégrée](../lab/evidence/phase6-admin-suppression/README.md) vérifie la création, deux redémarrages et la suppression réelle, ainsi que le refus d'un hub signé avec ports.
