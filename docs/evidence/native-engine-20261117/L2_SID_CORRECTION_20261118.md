# Recette recentrée sur L2 — 18 novembre 2026

- Cause constatée : contrôle production présent mais client refusé ; le pilote sélectionnait le SID de l'ancien service `KermariaVpnTunnel`, tandis que le client canonique utilise `KermariaVpnClientTunnel`.
- Correctif `9502abd3` : SID canonique exclusivement pour le build production ; SID ancien conservé uniquement pour le LAB géré. Contrôles de provenance thread/processus et IOCTL inchangés ; SYSTEM seul reste refusé.
- Tests du parent : quatre variantes unitaires passent et les trois SID correspondent à `sc.exe showsid`. Compilation EWDK isolée : 0 erreur, 0 avertissement ; InfVerif 0 ; Inf2Cat 0.
- Paquet interne de qualification `0.8.1.2` signé par le certificat de développement existant. Ce n'est pas une signature Microsoft. Le mode de test de la VM était déjà actif ; aucune protection de démarrage n'a été modifiée. Le certificat public du signataire a été ajouté à TrustedPublisher sur cette seule VM.
- Installation native `oem7.inf`, redémarrage effectué, pilote Running, SHA-256 `6F0138A1D353B4CB161E8F2CAC1E6C5B8517BD7E6544EE91C12387CCE0AF9D3C`. Point de retour `PRE-L2-DRIVER-20261118`, ID `ad16d71d-e88b-48cc-98f3-a3f3d4b0709c` ; ancien paquet conservé.
- SID du service canonique activé via SCM (`UNRESTRICTED`, valeur 1), sans élargir l'ACL du pilote. L'identité matérielle persistée et la MAC réelle `22:3E:DC:AB:DD:34` restent intactes.
- Le profil local de précontrôle utilise cette MAC réelle. La politique serveur reste en révision 2 avec l'ancienne MAC ; aucun trafic L2 n'est donc qualifié. Une révision 3 est préparée, non publiée, pour aligner seulement la liaison et son voisin sur la MAC réelle. Même certificat, port, VLAN, réseau, modes et échéance. Digest de politique : `8a7600d7e4ebedc147dceaf2f8e1e8df342a7ecad6fecd365b6d88665b2b27e8`.
- Attente : accord de revue MAC et connexion administrateur pour appliquer la transition via l'API, puis véritable essai L2 et capture des trames.

L'approbation automatique a refusé le nettoyage de cinq EXE unitaires dans TEMP (« blocked by policy »). Ils sont conservés ; ce refus ne concerne pas le pilote ni les tests natifs.
