# OpenVPN Community Windows natif — preuves DEV du 6 novembre 2026

Base propre `9ba96ae123d55d322a38470d3a2ec89dadccac20`, branche distincte
`codex/s12-openvpn-windows-native-lab`. Aucun fichier du worktree pilote modifié.
Le [rapport de livraison](../../../crates/kvp-openvpn/WINDOWS_NATIVE_LAB_20261106.md)
décrit commandes, périmètre, sécurité, résultats et limites.

**Résultat : positif natif TLS 1.3 / AES-256-GCM / TUN L3 / ICMP 3/3 chaque
sens, mauvaise empreinte serveur rejetée, retour ciblé au baseline vérifié.**
Il s'agit du banc opérateur Community externe sur les deux VM DEV privées,
sans admission fournisseur ni état `Connected` Kermaria.

## Fichiers

- `baseline-{wpf,server}.json` : relevés avant toute mutation de cet essai,
  identité/OS/topologie/checkpoints/protections, routes, adresses/interfaces,
  services, processus sans arguments/chemins, UDP, champs des règles/profils
  pare-feu, empreintes publiques des magasins observés. Le script
  `Read-Baseline.ps1` collecte par commandes Windows natives distinctes,
  sans charger le module d'inventaire refusé.
- `checkpoints.json` : nouveaux checkpoints après installation et avant
  génération de clés. Création par `Checkpoint-VM -VM <VM vérifiée> -SnapshotName
  KVP-OPENVPN-PRETUNNEL-20261106 -Passthru`, après vérification identité,
  topologie privée, absence de checkpoint homonyme ; aucune restauration.
- `attempt-01.json`, `attempt-02.json` : interruptions `IOException` du lecteur
  de journal concurrent et cleanup. Ni l'une ni l'autre ne prouve ICMP.
- `attempt-01-diagnostics-*`, `attempt-01-timeline-*` : marqueurs et lignes DHCP
  non sensibles, lus après arrêt ; pas de log brut. Le script de chronologie
  est conservé pour expliquer le diagnostic du lecteur.
- `attempt-03.json` : premier positif complet avec la correction de partage
  du journal, interfaces/routes et ICMP natifs 3/3 dans les deux sens.
- `attempt-04-wrong-pin.json` : seul pin serveur WPF volontairement faux,
  rejet natif d'empreinte, aucun TUN et zéro réponse ICMP, teardown réussi.
- `attempt-05-final-positive.json` : positif de la version livrée du banc,
  champs source/cible ICMP, contrôle des filtres au cleanup et hash exact du
  script exécuté. Le changement 04 → 05 ajoute le numéro autorisé `05` ;
  le chemin de scénario négatif ne change pas.
- `post-teardown-*` : état après les essais, avant réparation. Les routes,
  adresses, services, cartes et pare-feu sont revenus, mais DHCP IPv6 TAP
  est devenu `Enabled` au lieu de `Disabled`. Ce résidu est conservé en preuve.
- `restore-tap-dhcp-*` : restauration native précise de ce seul réglage,
  via `Restore-NativeTapBaseline.ps1`, sans suppression de route ou reboot.
- `final-*` : nouveau relevé complet après cette restauration.
- `verification.json` : comparaison hors ligne avec les relevés initiaux,
  `Passed=true` pour les deux VM, delta actif exactement limité aux trois
  routes attendues du TUN, delta final vide pour les champs comparés.
- `verify_evidence.py` : reproduction de cette comparaison, aucun appel réseau
  ni simulation de VPN. Ne garantit pas l'authenticité indépendante des relevés.
- `tests.json` : 51 tests Rust Windows existants, format et Clippy codes 0 ;
  portée OS/doubles distincte du natif OpenVPN des deux VM.
- `delivery-files.json` : SHA-256 des scripts livrés et de leurs rapports,
  pour faciliter la revue du contenu associé au commit Git.

Certains enums Windows désérialisés sont des objets avec deux clés `value`
et `Value`. Utiliser `ConvertFrom-Json -AsHashtable` sous PowerShell 7 ;
le comparateur Python les normalise explicitement vers la valeur textuelle.
Les empreintes publiques, IDs et adresses de banc ne sont pas des secrets.
Aucun certificat PEM, clé privée, credential ou contenu de profil runtime
n'est inclus dans le dépôt.

## Reproduction de la vérification sans mutation

```powershell
python .\lab\evidence\openvpn-windows-native-20261106\verify_evidence.py
```

Cette commande est une vérification de cohérence **des preuves déjà acquises**,
pas un nouvel essai natif. Les numéros de tentative du banc ont été consommés,
et ses répertoires invités sont conservés avec leurs journaux locaux sans clé.
Ne pas relancer le banc comme un test unitaire ; il prépare de vraies feuilles,
règles et processus dans les VM. Les checkpoints restent disponibles pour revue.
Les deux cibles de nettoyage antérieurement refusées n'ont pas été touchées.
