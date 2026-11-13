# Preuves OpenVPN Community Windows DEV — 6 novembre 2026

Base propre `bc172098bc00fcb590c7ab50218c4aca9abd20ed`, branche
`codex/s12-openvpn-windows-dev-qual`. Le
[rapport de qualification](../../../crates/kvp-openvpn/WINDOWS_DEV_QUALIFICATION_20261106.md)
fixe les opérations, limites et IDs exacts de restauration.

Les fichiers sont des relevés de cette mission, pas des fixtures de connexion.
Les identifiants/empreintes publics ne sont pas des secrets. Aucun credential,
chemin de credential, profil ou certificat privé n'est inclus.

- `provenance.json` et `gpg-status.txt` : sources officielles, empreintes,
  GPG et Authenticode du MSI avant installation.
- `preflight-{wpf,server}.json` : VM, topologie Private, stockage hôte et invité,
  Secure Boot, routes et services avant mutation.
- `rollback-created-*`, `rollback-restored-*`, `rollback-verified-*` : nouveaux
  checkpoints, restauration effective avant installation et disparition du
  témoin ; authentification DEV et baseline revérifiées.
- `install-*` : MSI contrôlé dans chaque invité, fonctionnalités sélectionnées,
  code 0 et absence de redémarrage demandé. Le journal MSI complet reste dans
  le répertoire LAB_ONLY de chaque invité, hors Git.
- `postinstall-*` : vrai `--version`, signature et hash EXE, services, TAP PnP,
  interfaces, absence de profils standard et de processus de tunnel.
- `driver-signature-*` : signature Windows de `tap0901.sys`, état noyau et
  politique d'exécution effective.
- `inventory-server.json` : sortie du collecteur sur le vrai Community serveur.
- `collector-refusal-wpf.json` : refus Windows du module ; aucune nouvelle
  tentative sur la cible ou modification de politique.
- `tests-inventory-*` : contrôles natifs système et fixtures distingués ; les
  dix contrôles supplémentaires du serveur lisent le vrai Community.
- `collector-tested-hashes.json` : fichiers exacts du collecteur/test transférés
  et exécutés sur le serveur, comparables aux sources de cette branche.
- `tests-rust.json` : résultats et environnement des tests Rust locaux existants.
- `final-*` et `baseline-comparison-*` : topologie, checkpoints conservés,
  services initiaux inchangés et cinq routes locales ajoutées par TAP sur chaque
  VM. Aucune route antérieure supprimée ni route par défaut ajoutée.
- `cleanup-refusal.json` : commande groupée de nettoyage rejetée avant
  exécution par le contrôle automatique ; fichiers hors Git conservés, aucune
  relance de suppression.

Les scripts de prévol/rollback/installation prennent un `PSCredential` existant
en paramètre. Ils ne le recherchent, ne l'affichent et ne le persistent pas.
Ils documentent les opérations effectuées ; **ne pas les relancer comme un test** :
l'installation refuse maintenant la présence de Community et l'établissement
du rollback refuse un checkpoint homonyme.

Les installations sont conservées pour revue. Les deux checkpoints neufs ont
été restaurés avec succès **avant** pose du MSI ; aucun rollback après pose
n'est revendiqué. Aucun dial, TLS ou TUN actif n'a été testé. La présence d'un
TAP signé ou d'un service Running n'est pas une connexion VPN.
