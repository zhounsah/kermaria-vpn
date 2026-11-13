# Kermaria VPN RC1 — Recette graphique native WPF et import Web

Date : 13 novembre 2026, Europe/Paris.
Branche : fix/rc1-wpf-native-qual-20261113.
Base : integration/v08-rc1-20261113, commit e0f16da79bc2.
Périmètre : VM KVP-SPEED8-CLIENT-20261110 sur vSwitch privé Speed8,
console Windows Administrateur session 1. Aucune production HOME.BZH.

## Constats

1. La capture WPF blanche n'est pas propre à la version de test :
   le client WPF MSI 0.8.4 d'origine produit également une capture
   blanche via CopyFromScreen alors que UI Automation y détecte
   40 contrôles. Cette seule image ne permet pas un verdict FAIL du rendu.
2. Le dialogue Adaptateurs réseau VPN de 0.8.4 est une vraie fenêtre
   Win32 visible. Son handle a été confirmé par EnumWindows/Win32,
   puis FromHandle via UI Automation y a identifié 55 contrôles,
   dont Actualiser. La recherche directe des fenêtres UIA sous
   RootElement manquait pourtant ce dialogue.
3. La version WPF de test self-contained, SHA-256 de l'exécutable
   C16ABC92824D10D95E9778693BCA5EFA2FD4619BC72BCDECCAE9BF35F5C801D3,
   a été lancée en session 1 sans remplacer le MSI ni les services.
   Elle expose 58 éléments dans Adaptateurs, dont Demander une carte L2/L3
   présent et activé.
4. Clic réel UI Automation sur Demander une carte :
   boîte Demander une carte VPN ouverte, avec Exporter pour
   approbation et Annuler activés. Clic réel sur Exporter :
   boîte Windows Enregistrer la demande publique pour la console Web
   ouverte. L'interface native de sauvegarde a été observée et
   son champ Nom du fichier identifié comme Win32 Edit/ID 1001.
5. Export graphique réel : fichier créé via le dialogue Windows,
   PASS_NATIVE_FILE_EXPORT. Taille 366 octets, SHA-256
   9949C4FA8A28755F5F7F86E7031E0EC54D2CB32079504F7DBFF519358DBDFEBC.
   Schéma kermaria-adapter-request-v1, kind=l3, org-lab,
   machine KVP-SPEED8-CLI, attestation untrusted_request_only.
   Chemin LAB :
   C:\LAB_ONLY\speed8-tunnel-20261112\rc1-wpf-inspection-20261113\
   adapter-request-native.json

## Passage du fichier WPF au contrat de la console Web

Le fichier réel a été transféré et re-haché sur RDC-07.
La Control API du contrôleur LAB était online, desired/applied rev4,
2 adaptateurs, 0 ordre pending. Sa projection dépourvue de secret,
révision+scope+adaptateurs, a été conservée dans .codex/build.

Le vrai parseAdapterRequest et prepareAdapterDraft de
server/web/src/adapterRequest.ts ont traité le fichier natif :
PASS_NATIVE_EXPORT_WEB_IMPORT_CONTRACT.

- Révision courante : 4 (2 adaptateurs).
- Brouillon en mémoire : révision 5 (3 adaptateurs).
- Aucun POST, aucune publication et aucune mutation de la configuration
  effective. Les refus inter-machine, fausse approbation et ancienne
  révision sont vérifiés. L'approbation opérateur reste nécessaire.
- SHA de la projection LAB rev4 :
  F3CC9F72F7612B2C962FCBC479549DA9BD253322BDBA2D60D03E500F00EBEB5A.
- Test reproductible :
  lab/rc1-wpf-native/Verify-NativeAdapterRequest.mjs
  avec les deux fichiers locaux hors Git fournis en arguments.
- Le fichier WPF est délibérément NON SIGNÉ : son contenu ne prouve
  ni l'identité du poste ni le droit de créer une carte.

## Retour baseline validé

Après qualification, l'interface WPF 0.8.4 d'origine a été restaurée
dans la session interactive Windows (PID 5932 au contrôle).
L'unique tâche diagnostique créée pour cette recette a été supprimée.
Le service KermariaVpnTunnel reste Running. Les deux adaptateurs Wintun
rev4 restent présents (Kermaria Speed8 L3 et Kermaria RC1 L3 Test).
Aucun MSI modifié, aucun nouveau pilote NDIS ni service de production.

## Limites ouvertes

PASS natif : ouverture des dialogues, export de demande et import
dans le validateur Web à partir de la vraie configuration rev4.
PARTIAL produit : ce test ne prouve pas encore une requête WSS
authentifiée, une approbation automatique ni la création d'une troisième
carte Windows. La création L3 via l'administration rev4 avait déjà été
qualifiée séparément.
BLOCKED Rust : émission réelle rev3 refusée par le contrôle d'exécution,
journal réel toujours en rev2. Ne pas contourner ni réutiliser la rev3
de simulation. Aucun nouveau tunnel QUIC/mTLS n'a été qualifié ici.
L2 non qualifié sur Speed8 : pilote NDIS toujours absent.

Les scripts instrumentés sont dans lab/rc1-wpf-native.
Les archives de transfert et la demande native sont conservées dans
les dossiers de qualification LAB / .codex exclus de Git.