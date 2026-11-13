# Démonstration et reconstruction — Kermaria VPN 0.8

## Périmètre exact

Banc Speed8 privé uniquement : client `KVP-SPEED8-CLIENT-20261110` et contrôleur `KVP-MANAGED-CTRL-LAB` sur `KERMARIA-SRV-01`. Le helper `lab/speed8-qualification/Invoke-Speed8Guest.ps1` vérifie les UUID, le vSwitch Private, l’unique carte Hyper-V et l’absence d’appartenance au domaine avant les commandes. Ne pas utiliser NDIS080 ni un serveur de production.

Le transport qualifié est le pair QUIC/mTLS Windows `lab/speed8-quic-peer`, source qualifiée historique `35542820`. Ce n’est pas le serveur Rust complet. Le certificat machine et le profil d’accès signé sont préprovisionnés ; le nouveau fichier de rattachement ne les remplace pas. Le contrôleur ne possède pas d’autorité Rust opérationnelle dans ce banc.

## Parcours manuel

1. Ouvrir la console réelle du contrôleur sur son adresse loopback `http://127.0.0.1:5088` dans la VM, puis ouvrir une session administrateur selon sa configuration existante. Ne pas publier son secret ni utiliser les modes UI mock.
2. Dans **Clients → Postes et adaptateurs administrés**, sélectionner `KVP-SPEED8-CLI`. Charger le brouillon, créer ou sélectionner la carte L3 et le profil autorisé, publier la révision puis demander son application. Vérifier séparément les révisions désirée/appliquée et le relevé récent du poste.
3. Après approbation de l’identité machine et publication d’une configuration centrale, télécharger le fichier public d’enrôlement. Il expire, désigne une seule organisation, une machine et un UUID d’enrôlement, et ne contient aucun secret.
4. Sur le client, ouvrir WPF avec un administrateur local élevé pour le rattachement initial. Dans **Enrôlement / Identité**, cliquer **Rattacher ce poste à la console**, sélectionner le JSON et attendre **Enrôlement authentifié enregistré**. Un fichier d’un autre UUID est refusé avant la persistance. Un même rattachement déjà configuré a un message distinct.
5. Dans la console, demander l’application de la configuration reçue. WPF doit proposer seulement les profils attribués, après application. Le mode Kermaria est le fournisseur L3 raccordé à la gestion centrale ; les protocoles standards nécessitent le contrat de distribution décrit dans `CONTRAT_INTEGRATION_ADMINISTREE_08.md`.
6. Dans **Connexion**, choisir le profil et **Connecter**. `Connected` doit provenir du service, avec le transport observé et les adresses actives. Contrôler également Windows, le pair et les échanges TCP/ICMP. L’envoi d’un ordre ou le seul état SCM Running ne suffisent pas.
7. Déconnecter depuis WPF ou Web, puis vérifier l’absence de l’adresse `10.254.88.2`, de la route `10.254.88.0/30` et le retour au MTU initial. La déconnexion Web annule aussi l’intention locale de reprise.
8. Pour Always On et le redémarrage, configurer explicitement le profil Always On dans la console puis appliquer une nouvelle révision. Une connexion imposée utilise le workflow de dérogation existant pour sa suspension locale ; un bouton ordinaire ne doit pas contourner cette politique.

Les documents d’autorisation L3 et de pair sont bornés dans le temps. Vérifier leur expiration réelle avant la démonstration. Le renouvellement du laboratoire utilise la clé existante non exportable via `lab/speed8-qualification/Sign-Speed8Configuration.ps1` dans le contrôleur ; ne pas émettre un certificat ou modifier une CA pour relancer une démo.

## Tests automatisés natifs

Le navigateur peut être exécuté localement avec le vrai backend à travers `lab/v08-web-wpf/Serve-Speed8Admin.ps1 -Workspace <worktree>`. Le relais transporte HTTP via PowerShell Direct privé ; il ne crée aucune réponse fictive. Il conserve uniquement une copie temporaire du jeton administrateur sous `.codex/private-web-qa`, avec ACL restreinte, à supprimer après la recette.

`lab/v08-web-wpf/web-native.mjs` accepte les phases `state`, `export`, `configure`, `apply`, `disconnect`, `always-on`. Paramètres d’environnement : `KVP_PLAYWRIGHT_MODULE`, `KVP_BROWSER_EXE`, `KVP_ADMIN_TOKEN_FILE`, `KVP_EVIDENCE_DIRECTORY`, `KVP_WEB_URL` facultatif. Les chemins de secrets sont fournis par fichier protégé et ne sont jamais imprimés. Aucun `page.route` ni moteur doublé ne remplace le service.

`lab/v08-web-wpf/WpfNativeProof.csproj` s’exécute seulement dans le client Speed8, via une tâche Interactive dans sa session de laboratoire. Il vérifie l’UUID, le chemin de l’application et utilise UI Automation pour les boutons réels (`inspect`, `enroll`, `connect`, `disconnect`). La phase `enroll-service` est un test IPC distinct qui porte explicitement `wpfButtonTested=false`. Les captures écran d’une session sans affichage actif peuvent rester stagnantes : utiliser les relevés UIA et les preuves système pour les commandes fonctionnelles, sans les présenter comme une recette visuelle.

`lab/speed8-functional-probe` contrôle le routage automatique par les adresses du tunnel, l’écho TCP avec empreinte et de petits paquets UDP. Les pings et probes de ce lot ne sont pas des benchmarks de performances.

## Reconstruction du client signé

Sources binaires du candidat 0.8.4 : `c3cecb16384f469410aff72b8bf9d64fcd745741`. Utiliser un worktree propre sous le dossier du projet. Compiler et publier séquentiellement : des publications concurrentes de versions de fichiers différentes dans un même worktree peuvent contaminer les sorties partagées ; le garde-fou de version du build refuse ce mélange.

Prérequis observés : .NET SDK 10.0.403, WiX installé dans les outils .NET locaux, Wintun 0.14.1 et WireGuardNT 1.1 officiels avec DLL, licences et archives épinglées par les vérifications du dépôt. Le certificat de signature local utilisé est `Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034` ; sa clé reste dans le magasin Windows. Ces prérequis doivent être vérifiés sur une autre machine.

```powershell
& windows/msi/active-l3/Build-SignedClient.ps1 `
  -OutputDirectory '<dossier neuf sous le projet>' `
  -WixExe '<chemin vers wix.exe>' `
  -WintunDirectory '<SDK Wintun vérifié>' `
  -WireGuardSdkDirectory '<SDK WireGuardNT vérifié>' `
  -ProductVersion '0.8.4' `
  -CertificatePath 'Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034'
```

Contrôler `Test-Structure.py <MSI> 0.8.4`, `Test-Manifest.ps1 -Directory <sortie> -ExpectedCommit <commit> -RequireClean`, puis la signature et l’empreinte dans la VM avant installation. Chaque reconstruction a son ProductCode, sa signature et son manifeste propres.

Le MSI installe cinq services, WPF, le démarrage du tray à l’ouverture de session et les dépendances épinglées. L’Updater est manuel et reste arrêté sans sa configuration. Les profils machine sous ProgramData sont conservés par l’installation et la désinstallation. Aucun pilote NDIS Kermaria n’est inclus ni déclaré distribuable publiquement.

## Limites de qualification

La recette native ne vaut pas qualification de production, de Windows Server 2025, de nouveaux protocoles ou du pilote KVD2. Le rattachement suppose une identité machine et un profil d’accès signé préprovisionnés. Le contrat de distribution complète des profils d’accès reste à intégrer côté autorité de configuration. L’administration des organisations/hubs/ports/politiques et la révocation immédiate du plan de données Rust nécessitent une autorité moteur réellement raccordée. Le contrôleur Speed8 actuel ne la fournit pas ; un refus du canal administré ne doit pas être présenté comme une révocation instantanée prouvée du pair QUIC.
