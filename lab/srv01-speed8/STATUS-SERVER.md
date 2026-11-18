# LAB_ONLY — coordination serveur Speed8

État au 10 novembre 2026 vers 19 h 19, heure de Paris.

- VM Linux serveur Hyper-V : `f4a2b1ce-d6e3-46c1-9318-7079afdd1765`. Son UUID SMBIOS invité est `ee094c5c-0dd3-49cc-b040-d5a3a8811dea`.
- Le runner parent était confirmé actif sur quatre écouteurs TCP 5201 ; expiration estimée vers **19 h 35**. Ne pas redémarrer pendant la campagne. La variante locale à 60 minutes a été préparée mais **n'est pas appliquée au runner en cours**.
- Collecte serveur démarrée et échantillons initiaux vérifiés : `/root/kvp-speed8/protocol-traces.log`. Elle enregistre toutes les deux secondes `swanctl --list-sas`, `wg show wg-speed8 latest-handshakes`, `wg show wg-speed8 transfer` et les compteurs d'interfaces PPP, sans `wg showconf` ni clés privées. Fin estimée vers 19 h 50.
- Le parent a signalé WireGuard, IKEv2 et L2TP/IPsec connectés avec probes ; **ces états sont rapportés par le parent, pas encore vérifiés ici par lecture des traces**. Les SA, handshakes, compteurs et PPP doivent être extraits et associés aux fenêtres temporelles des tests. La collecte PPP et SA reste active.
- JSON complet : `/root/kvp-speed8/server-results.json`. Export HTTP privé en lecture seule, limité aux IP `198.18.90.1` et `198.18.90.2` : `http://198.18.90.1:8082/server-results.json` et `http://198.18.90.1:8082/protocol-traces.log`. Accès HTTP local au serveur et contenu initial des deux fichiers vérifiés ; accès depuis client et transfert final à vérifier.
- Helper sur SRV-01 : `F:\KermariaVPN\LAB-Speed8-20261110\SERVER\benchmark-transfer\Collect-Speed8Evidence-SRV01.ps1`, avec `-ConfirmLab LAB_ONLY -ClientCredential <PSCredential>`. Il lit via PowerShell Direct et HTTP dans la mémoire du client, puis écrit sous `F:\KermariaVPN\LAB-Speed8-20261110\SERVER\private\evidence-<horodatage>`, vérifie les empreintes et l'identité du JSON. **Non encore exécuté ni validé de bout en bout.** Les identifiants restent hors commandes et journaux en clair.
- Autre aide facultative pour le responsable du client : `lab/srv01-speed8/fetch-speed8-evidence.ps1`. Ne pas modifier le client ni le payload signé sans coordination.
- Preuve console de l'installation : `F:\KermariaVPN\LAB-Speed8-20261110\SERVER\console-install-02.png` ; services, runner et contrôles HTTP initiaux : `SERVER\console-evidence-02.png`.
- Le parent récupère les deux fichiers par lecture PowerShell Direct depuis le client après la fin du banc et prend leur validation. Aucune récupération complète du JSON n'est encore constatée.
