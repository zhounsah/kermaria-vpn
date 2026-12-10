# Banc Windows 11 distinct pour le MSI client 1.0.20

Le propriétaire a autorisé un banc de recette séparé du clone SSL. `KVP-CLI-MSI-1210` (`4e9bc068-4031-43c1-b5b5-80dc9cb7447e`) utilise une image Windows 11 Pro 25H2 épinglée, un VHDX autonome sur `F:`, deux vCPU et une mémoire dynamique 2/2/4 Gio. Les cartes restent sans raccordement. [Média contrôlé](client-windows11-media.json) · [Objet Hyper‑V initial](client-windows11-created.json)

Le premier `ComputerName` contenait 16 caractères. Setup l’a rejeté pendant `specialize`, comme l’indiquent la console et le journal Panther. Le VHDX du premier passage est préservé. Le deuxième VHDX autonome repose sur la même image, avec le nom Windows `KVP-MSI-CLI10`. L’OS indique `IMAGE_STATE_COMPLETE`, `OOBEInProgress=0`, Secure Boot et TPM actifs, aucun domaine ni route par défaut. HVCI est inactif. [Diagnostic du premier passage](client-windows11-oobe-specialize-error.json) · [VHDX corrigé](client-windows11-corrected-disk.json) · [Relevé invité](client-windows11-boot.json)

## Confiance de signature et blocages

- **Dépôt des éléments publics terminé.** Seule la racine autorisée `60AB363ABA5E763DE4B4FB7C5695A09C08660E5B` a été ajoutée au magasin `LocalMachine\Root` du nouvel invité. La paire base/delta, vérifiée avec `certutil -verify`, a été ajoutée au magasin CA de la même VM. La CRL delta est valide jusqu’au 14 décembre à 21 h 19, heure de Paris. Les MSI client 1.0.16 et 1.0.20 sont déposés et leurs empreintes concordent. [Entrées publiques](client-public-trust-inputs.json) · [Dépôt invité](client-public-trust-installed.json)
- **Sonde LocalSystem bloquée.** Retour de tâche `1`, aucun reçu, événement PowerShell/Operational `4100` enregistrement `105`. La politique effective `Restricted` a refusé le lancement du script. Sa syntaxe a passé la lecture. [Diagnostic du refus Windows](client-system-trust-policy.json)
- **HVCI non qualifié.** La tentative de préparation système comprenant HVCI a été rejetée avant exécution avec `blocked by policy`. Le passage n’a pas été rejoué. [Reçu du refus plateforme](client-windows11-preparation-policy-refusal.json)

À ce stade, le MSI client n’avait pas encore été exécuté. Les refus ci-dessus restent applicables aux opérations visées.

## Cycle Windows Installer du 10 décembre au soir

Le banc sans interface raccordée démarre Windows 11 Pro 25H2, build 26200, avec Secure Boot actif et HVCI inactif. Sous l’identité opérateur de l’invité, les deux MSI signés passent Authenticode et la vérification de chaîne avec révocation en ligne. Checkpoint de retour ProductionOnly `f5d44964-1b45-4e04-88e2-f4ba887e1286` avant la première installation.

Entre 22 h 53 et 22 h 57 Paris, Windows Installer retourne cinq fois le code 0. Le parcours couvre la 1.0.16 sur base vierge, la mise à niveau 1.0.20 avec conservation et attribution de l’accès local, puis réparation, désinstallation et réinstallation 1.0.20. Le fichier d’accès machine créé pendant la mise à niveau reste protégé et conserve son SHA-256 `1029870F81FAECBA92CFE4EEE4210BF97DF55ED02D2DB4FFB398204D627425B4` après les opérations suivantes.

À 22 h 57, le callback natif annule une réparation de la 1.0.20 après observation de `InstallInitialize` et `InstallFiles`. Le code est 1602 et les états de départ sont identiques après retour arrière pour le produit enregistré, le SHA-256 de l’exécutable client, l’accès local et les cinq services. Le banc revient Off à 22 h 58 min 36 s, sans NIC raccordée. Le point de départ est conservé.

La compatibilité HVCI, la preuve de chaîne propre au contexte LocalSystem, la conservation de profils peuplés et les essais de tunnel et d’Always On restent ouverts. [Reçu du cycle natif et de son annulation](client-windows11-native-cycle-1020.json).

## Profils peuplés, politique machine et installation vierge 1.0.20

Sur le même Windows 11 isolé, le service 1.0.20 importe et énumère deux profils de fixture, L2 DHCP et L3 IPv4. Il refuse la première paire L3 de documentation. Le même profil de fixture avec une paire IPv4 privée /30 est accepté. Les opérations MSI réparation, désinstallation, installation 1.0.16 avec données existantes et mise à niveau 1.0.20 retournent toutes 0. Les deux profils, leurs configurations de confiance, les droits du client et le journal d’import conservent leurs six empreintes et DACL. Le service 1.0.20 énumère à nouveau les deux profils après la mise à niveau.

La politique machine locale pousse le profil L3 et masque le mode avancé. Le service installé refuse la revue de profil, la déconnexion et la demande de connexion avec le profil L2. Après retrait de la politique de test, le client reste Idle avec les deux profils. Aucun trafic VPN ni déploiement GPO/MDM n’a été exécuté.

L’état peuplé est conservé dans le checkpoint `ddc2e53b-f35c-4d4e-8977-2450ce8f4026`. Le checkpoint initial `f5d44964-1b45-4e04-88e2-f4ba887e1286` est ensuite restauré dans cet invité isolé. Le MSI exact 1.0.20 installé directement sur cette base vierge retourne 0. Les cinq services restent arrêtés et aucun profil n’est créé. Secure Boot est actif, HVCI est inactif. La VM est restituée Off, sans NIC raccordée, avec ses deux checkpoints à 23 h 28 min 49 s Paris. [Reçus du lot](client-windows11-profiles-and-machine-policy-1020.json).

## Entrée et sortie IPv4 natives de Wintun

À 23 h 35, sur le même Windows 11 sans NIC raccordée, le test natif du commit exact de la 1.0.20 utilise la DLL Wintun installée par ce MSI. La signature est valide et le SHA‑256 `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE` correspond à la distribution AMD64 épinglée. La pile Windows émet une requête ICMP IPv4 sur l’adaptateur Wintun temporaire et reçoit la réponse injectée par la fixture. La paire privée est `10.254.91.1/30` et `10.254.91.2`.

Le test retourne 0. Après clôture, il ne reste ni adaptateur de fixture, ni adresse, ni route associée. La route par défaut reste absente. La VM retrouve l’état Off, sans NIC raccordée et avec ses deux checkpoints à 23 h 36. Ce test couvre le pilote et la pile IPv4 locale. Il n’exerce aucun tunnel vers une passerelle. [Reçu Windows et restitution](client-windows11-wintun-1020.json).

## Entrée et sortie Ethernet natives de TAP-Windows6

À 23 h 46–47, sur KVP-CLI-MSI-1210 sans lien externe, le programme d’installation officiel OpenVPN épinglé passe Authenticode dans l’invité. Le transform audité sélectionne seulement Drivers et Drivers.TAPWindows6. L’installation et la désinstallation retournent 0. Le pilote natif signé 9.27.0.0 effectue deux cycles avec la pile Windows, ARP diffusion/réponse et aller-retour ICMP de 1 500 octets IPv4. Les deux ouvertures du TAP temporaire précèdent son retrait.

Le produit de test est retiré. Il reste zéro TAP, zéro adresse de test et zéro route par défaut. La VM est Off sans NIC, avec ses deux checkpoints à 23 h 47 min 47 s Paris. La preuve porte sur la carte et la pile IPv4 locales. Le pont, les flux dans le tunnel et la reconnexion VPN restent distincts. [Reçu Windows et restitution](client-windows11-tap-1020.json).

## Démarrage avant ouverture de session

Le 11 décembre, le MSI client 1.0.20 (`4ddddd28`, SHA‑256 `F0A87F61…C6EE`) enregistre quatre services à la demande et laisse le service de mise à jour désactivé. La lecture de la table `ServiceInstall` et le démarrage natif de Windows 11 build 26200 sans session interactive concordent. L’essai utilise le banc sans NIC, Secure Boot actif et HVCI inactif.

Le passage temporaire du superviseur et du tunnel en mode automatique lance le superviseur, la politique et le gestionnaire de notification sous LocalSystem. Le service tunnel est arrêté à la fin de la fenêtre d’observation. Windows enregistre l’événement SCM 7023, numéro 1265, à 00 h 42 min 09 s, avec une exception générique. Le code exact du candidat impose le mode manuel au service tunnel canonique via `RequireConfiguredStart` et `L3ActiveScmPolicy.ValidStartType`. La suite `--canonical-root` confirme cette règle. Always On reste à qualifier via un enrôlement et un démarrage autorisés.

Le mode manuel des deux services est rétabli puis relu après le démarrage suivant. L’invité revient Off, sans NIC et avec ses checkpoints inchangés à 00 h 45 min 23 s Paris. Aucun trafic, aucune ouverture de session et aucune distribution GPO/MDM dans ce scénario. [MSI, démarrages et restitution](client-windows11-prelogon-1020.json).
