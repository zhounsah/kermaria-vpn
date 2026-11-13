# Kermaria VPN — Adaptateurs Speed8 et demande WPF

Date : 13 novembre 2026 (Europe/Paris)
Projet : RC1 LAB_ONLY. La production HOME.BZH, les GPO et main sont inchangés.

## Validation native : creation L3 depuis l'administration

Le contrôleur Speed8 a été adressé par le helper officiel PowerShell Direct, et
les API v0.8 existantes ont été appelées avec un jeton admin lu UNIQUEMENT dans
l'invité (jamais émis dans les sorties). Etat initial :

- Client KVP-SPEED8-CLI enrôlé, WSS en ligne.
- Révision desired=applied=3, aucun ordre en attente.
- Carte initiale Kermaria Speed8 L3 conservée.
- Poste use_vpn=true, manage_adapters=false ; ce dernier interdit la
  création locale indépendante, pas la configuration centrale par un admin.

Publication officielle PUT /api/v1/managed-adapters/KVP-SPEED8-CLI/configuration :
- Révision 4, nouvelle carte L3 nommée Kermaria RC1 L3 Test.
- ID : 72602872-cfbc-480d-a619-51635aaad1d8 ; génération 4.
- Configuration SHA-256 : 6D3D1A25105135E8FECCF71043954C020892381F1A259EE3D165D001A9ECE06C.
- HTTP 202 (requested), suivi d'un POST /operations/idempotent
  id 49d7deb5-b98c-4526-abef-4fcec303b4dc.
- Résultat serveur : applied, révisions desired/applied 4, en ligne.
- Vérification indépendante Windows Get-NetAdapter : Kermaria RC1 L3 Test,
  Kermaria Managed Tunnel, interface GUID
  93DC21EF-2525-AED6-B57C-73F9F45A0EBB, ifIndex 21.
- Carte existante : GUID 3E9EC6E2-401E-603D-E229-72B74EAF3E7D.
- Nouvelle carte déconnectée : présence native PnP réussie, mais aucun
  trafic VPN, route ou session sur cette carte n'est revendiqué.
- Avant la modification, la configuration rev3 a été conservée sous
  C:\LAB_ONLY\speed8-tunnel-20261112\rc1-managed-adapter-20261113
  dans l'invité contrôleur, sous ACL LAB restreintes.

## L2 : prérequis indisponible sur Speed8

La VM Speed8 ne possède aucun paquet Kermaria NDIS dans le DriverStore.
Les deux cartes existantes sont Wintun, sans miniport KVD2.
Il serait trompeur de prétendre avoir créé une carte L2 par ce workflow.
L'installation NDIS 0.8.1.2 reste PARTIAL dans le banc NDIS080 (reprise
PnP multicycle ouverte), et ne doit pas être promue implicitement sur Speed8.

## Demande d'adaptateur depuis WPF : première étape codée

Le client WPF ouvre une fenêtre "Demander une carte L2/L3", sélectionne
le type et le nom, lit ClientInfo + ManagedAdapters depuis le vrai
service IPC et refuse si le poste n'est pas enrôlé ou si la gestion
centrale est indisponible. Il exporte une demande JSON publique de
schéma kermaria-adapter-request-v1, valable une heure.

Le fichier est volontairement marqué untrusted_request_only : ce n'est
PAS une preuve cryptographique d'identité, un droit d'installer un
adaptateur, une politique signée ou un acte d'administration.

La console Web peut importer la demande uniquement avec canConfigure,
vérifier organisation, poste, enrôlement central, expiration, format et
absence de doublons, puis préparer un brouillon de révision monotone.
L'opérateur doit contrôler le poste et le besoin, publier explicitement,
appliquer la révision et vérifier l'interface Windows. L'import ne
déclenche aucune commande automatiquement.

Ce lot n'est pas encore un processus de demandes cryptographiquement
authentifiées et transmises automatiquement sur WSS. Un tel flux
nécessitera une intention durable serveur avec identité et approbation.

## Blocage Rust / connexion WPF

La politique de données Rust conservée a la révision 2, SHA-256
79FF4E4B0895AFC9F334487B47062898340B6F2A9D5220AD77C542C64A3E5444,
expirée le 13 novembre à 11:01:02 (Paris), avec la fingerprint du
certificat client actuel parmi revoked_subjects (vérification native).
L'outil de signature historique refuse de préparer une révision
sur base expirée. La clé du signataire est hors de la VM, et les
journaux anti-rejeu doivent être préservés.

Pas de nouvelle autorisation de données active : ne pas redémarrer
avec la révision 1 ni effacer revocation/journal. Une réhabilitation
explicite via nouvelle révision signée et auditée, ou une nouvelle
identité certifiée, doit être conçue et qualifiée avant les clics
WPF Connect/Disconnect contre Rust.

La session graphique Windows Speed8 est désormais ouverte ; elle
permettra les interactions WPF dès qu'une nouvelle campagne
autorisée aura été établie.

## Validation de code

- WPF Release : compilation PASS, zéro erreur et avertissement.
- Tests contrat WPF incluant demande invalide/expirée, machine
  non enrôlée et type refusé : PASS.
- npm test : 59/59 PASS.
- tsc + Vite build : PASS.

Aucun MSI unifié construit et aucun nouvel exécutable de cette
fonction de demande n'a encore été installé dans le client Speed8.