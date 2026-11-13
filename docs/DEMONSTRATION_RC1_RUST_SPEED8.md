# Démonstration RC1 Rust / Speed8

## État du banc livré

La recette a été exécutée puis le baseline restauré. Il n’y a plus de serveur
Rust en fonctionnement sur le contrôleur. La politique de campagne conserve
la révocation de la cliente. Ne pas promettre qu’une commande de relance suffit
à rouvrir ce droit. Les preuves historiques de cette campagne se vérifient sans
réactiver le laboratoire :

```powershell
python lab/rc1-rust-speed8/verify_evidence.py
```

Cette commande contrôle signatures publiques, cohérence des observations,
trafic, révocation, capture et retour arrière. Elle retourne volontairement
`overall=PARTIAL`, conformément à l’absence de recette WPF visible.

## Compilation locale

Ajouter au PATH Cargo et le `bin` de MinGW-w64 WinLibs déjà installé. Fixer
`CARGO_TARGET_DIR` sous le projet, par exemple `.codex/build/cargo`.

```powershell
cargo build -p kvp-server --bins --release --locked
cargo test -p kvp-policy -p kvp-transport-quic -p kvp-server --locked
./scripts/Test-RC1-Integration.ps1
dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests/Kermaria.ControlApi.IntegrationTests.csproj -c Release
npm --prefix server/web ci
npm --prefix server/web run build
npm --prefix server/web test
```

Les services et le pilote ne sont pas installés par ces commandes. Le binaire
Rust vérifié a6 et le payload API complet restent sous `.codex/delivery-rc1`.
Leur manifeste est public dans le dossier des preuves.

## Préparation autorisée d’une nouvelle campagne

Utiliser exclusivement les deux VM Speed8 et les vérifications du helper
`lab/speed8-qualification/Invoke-Speed8Guest.ps1`. Les scripts ajoutés dans
`lab/rc1-rust-speed8` sont propres à cette campagne et portent des gardes sur
les identités et les fichiers. Plusieurs sont volontairement à usage initial :
ils refusent une sauvegarde ou un journal préexistant plutôt que les écraser.

`Get-Speed8PublicTrust.ps1` lit les certificats publics et CRL du banc, sans
exporter les clés. `prepare_policy.py` ne prépare qu’une première politique :
il refuse de réémettre la même révision. Une reprise exige les journaux existants
et une révision supérieure approuvée. Le signataire Ed25519 doit rester hors
service Web, sous ACL restreintes ; il n’est pas une CA TLS.

Le lanceur réel `Run-Speed8Rust.ps1` a été exécuté sous LocalSystem par la tâche
`KVP-RC1-Rust-20261113`. Il sélectionne le certificat CNG, la CRL, les listeners,
le port Wintun signé, les tokens de statut/contrôle distincts et le journal.
La tâche de cette campagne a été retirée lors du retour arrière : vérifier les
préconditions et la configuration sauvegardée avant tout nouveau déploiement.

`Publish-Speed8Engine.ps1` transfère un payload SHA-256 vérifié, conserve les
journaux et refuse un moteur encore actif. `Install-Speed8Api.ps1` sauvegarde
les fichiers remplacés et conserve les fichiers publics de CRL existants.
`Renew-Speed8Access.ps1` ne renouvelle que l’enveloppe LAB existante, avec la
même clé CNG et le même hash de profil ; il ne crée aucune identité.

## Parcours Web, signature et données

Le parcours natif exécuté est dans `lab/rc1-rust-speed8/web-native.mjs` :
`state`, `prepare`, `confirm`. Le relais `Serve-Speed8Admin.ps1` transporte
HTTP par PowerShell Direct privé ; il ne fabrique aucune réponse. Un fichier
local de token à ACL restreintes est requis. Sa suppression a été incluse dans
le nettoyage refusé de cette campagne ; il reste protégé, le relais étant arrêté.

Dans la console, ouvrir la session, choisir Ports, sélectionner la liaison
801, saisir l’opération et un motif, enregistrer puis télécharger l’intention.
La simple demande n’a aucun effet sur les données. Le signataire réel utilise :

```text
kvp-port-change-approve-lab INTENTION POLICY SIGNATURE PUBLIC_KEY PRIVATE_SIGNER_KEY SIGNER_JOURNAL SIGNER_JOURNAL_SECRET EXPIRATION_UNIX OUTPUT_POLICY OUTPUT_SIGNATURE
```

La clé privée concernée est celle de politique Ed25519, jamais la clé TLS CNG.
Vérifier l’identité, la base et la portée ; ne pas substituer un autre document.
Publier les octets signés dans le moteur, puis reprendre l’intention avec sa
même clé et son motif. « Vérifier la politique appliquée » exige une réponse
réelle du moteur. Dans cette campagne, la révision 2 a fermé les données et
refusé une nouvelle connexion, alors que le WSS continuait d’observer le poste.

La sonde `service-probe/ServiceProbe.csproj` utilise le vrai superviseur et son
challenge IPC. Elle distingue explicitement cette preuve d’un bouton WPF.
Les sondes de trafic préexistantes `Speed8Probe.exe` ont échangé 32 Kio avec
hash, des datagrammes et des pings sur les IP du tunnel. Le compteur du fabric
et la capture UDP 4438 corroborent le même transport Rust.

Pour une preuve WPF, l’opérateur doit ouvrir la session Windows du client.
Aucune automatisation du dialogue d’authentification Windows n’est prévue.
Ne pas relire l’ancienne démonstration WPF contre le pair Windows comme une
preuve de connexion à Rust.

## Arrêt et retour arrière

L’arrêt Rust utilise le fichier protégé `shutdown.request`, sans tuer le
processus de force. `Test-Speed8PolicyPersistence.ps1` a démontré le refus
de l’ancienne révision puis la reprise de la politique révoquée sans effacer
le journal. `Restore-Speed8Baseline.ps1` restaure les 350 fichiers et la
configuration API, l’autorisation cliente initiale, puis contrôle les ressources
réseau du lot. La référence MSI 0.8.4 est conservée.

Les copies de staging doivent employer le copieur corrigé du dernier commit,
pas celui de l’archive de sources fonctionnelles antérieure. La correction des
ACL, la rotation des jetons runtime et les nettoyages refusés sont consignés
dans le rapport. Ne pas réutiliser les secrets HMAC de la campagne close.
