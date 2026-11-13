# Speed8 SRV-01 — campagne terminée

- PASS le 10 novembre 2026, code natif et tâche SYSTEM zéro.
- Client et serveur : 8 vCPU et 4 Gio fixes, une carte chacun sur le switch privé KVP-SPEED8.
- WireGuard : 1 551,35 / 2 865,15 Mbit/s médians client vers serveur / serveur vers client.
- IKEv2 : 571,64 / 638,87 Mbit/s ; L2TP/IPsec : 324,75 / 273,69 Mbit/s.
- 32 enregistrements appariés, dont 24 mesures utiles et huit échauffements exclus. Trois pings réussis par protocole.
- Nettoyage client vérifié : zéro adresse native, route de pair, carte WireGuard active ou processus de test restant. Empreinte L3 de l'hôte inchangée.
- Deux VM arrêtées proprement après collecte ; disques conservés, artefacts clients protégés par ACL. Aucun agent de préparation actif.
- Rapport : ../evidence/srv01-speed8-20261110/README.md ; preuves JSON et traces serveur compressées dans ce répertoire de preuves.
