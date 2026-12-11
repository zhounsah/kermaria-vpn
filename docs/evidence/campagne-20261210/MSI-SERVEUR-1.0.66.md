# MSI serveur 1.0.66 · recette interne

Le 11 décembre 2026, le paquet signé 1.0.66 a été construit sur RDC‑07 à partir de `d47f561db0126a27d348e09f4c26eaca05ed3fe7`. Il inclut le compteur `oversizedCaptureRejections` intégré dans `7740a0dc`. Le fichier livré dans `Releases/Serveur/1.0.66/Recette-interne/` a le SHA‑256 `6056D82064025BC6DA92B4B88B85FAA44A8EF4AD5EAEB75D266C702E0F999A46`. **Candidat interne signé et vérifié hors installation, verdict de production NO-GO.**

| Contrôle | Verdict | Preuve et portée |
| --- | --- | --- |
| Signature et révocation | PASS | Authenticode `Valid` pour le MSI et sa copie livrée. Chaîne du signataire de code vérifiée depuis le poste opérateur, révocation `Online / ExcludeRoot / NoFlag`. Le manifeste `39360BC8…7333` et le CMS détaché ont le même signataire. |
| Contenu et extraction | PASS | Les 2 394 associations ID, chemin et empreinte de la charge extraite correspondent au plan de construction. L’audit de marqueurs connus passe sur la charge et la maintenance avec l’exception de métadonnées cryptographiques de recette interne. |
| Permissions du répertoire d’installation | PASS statique | WiX WIX1059 omet une relation dans la représentation décompilée. La base MSI lue en lecture seule contient le lien `MsiLockPermissionsEx` vers `CreateFolder` pour `SERVERFOLDER`, le composant `ServerRootSecurity` et la DACL attendue. La DACL lors d’une installation 1.0.66 reste à mesurer. |
| Non-régression SSL | PASS en boucle locale | 83 tests Rust, 109 contrôles du composant commercial, compilation Web et vérification navigateur du compteur. Les suites TLS Password et fabric passent, y compris le VLAN exporté par le compilateur de console. En endurance TLS de 60 s, 12 001 trames et 8 344 060 octets sont vérifiés par sens. |

La 1.0.65 reste le paquet installé sur SRV‑25. La recette 1.0.66 doit relever le compteur sur le pont actif et comparer les pertes, retransmissions et débits par sens sur un trajet natif. Aucun gain de débit physique n’est établi par les mesures en boucle locale.

Les reçus d’extraction, des tables MSI et des audits sont conservés dans `.codex/builds/server-msi-1.0.66/`. Les sorties de non-régression TLS de ce passage sont conservées dans `.tmp/campaign-1210/server1066-tls-regression.log` et `.tmp/campaign-1210/server1066-tls-soak-60s.log`.
