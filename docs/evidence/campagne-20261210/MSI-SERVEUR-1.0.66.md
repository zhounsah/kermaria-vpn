# MSI serveur 1.0.66 · recette interne

Le 11 décembre 2026, le paquet signé 1.0.66 a été construit sur RDC‑07 à partir de `d47f561db0126a27d348e09f4c26eaca05ed3fe7`. Il inclut le compteur `oversizedCaptureRejections` intégré dans `7740a0dc`. Le fichier livré dans `Releases/Serveur/1.0.66/Recette-interne/` a le SHA‑256 `6056D82064025BC6DA92B4B88B85FAA44A8EF4AD5EAEB75D266C702E0F999A46`. **Candidat interne signé et vérifié hors installation, verdict de production NO-GO.**

| Contrôle | Verdict | Preuve et portée |
| --- | --- | --- |
| Signature et révocation | PASS | Authenticode `Valid` pour le MSI et sa copie livrée. Chaîne du signataire de code vérifiée depuis le poste opérateur, révocation `Online / ExcludeRoot / NoFlag`. Le manifeste `39360BC8…7333` et le CMS détaché ont le même signataire. |
| Contenu et extraction | PASS | Les 2 394 associations ID, chemin et empreinte de la charge extraite correspondent au plan de construction. L’audit de marqueurs connus passe sur la charge et la maintenance avec l’exception de métadonnées cryptographiques de recette interne. |
| Permissions du répertoire d’installation | PASS | La base MSI lue en lecture seule contient le lien `MsiLockPermissionsEx` vers `CreateFolder` pour `SERVERFOLDER`, le composant `ServerRootSecurity` et la DACL attendue. Sur MSI-FRESH, la lecture native après mise à niveau confirme les mêmes ACE binaires dans une DACL protégée à propriétaire SYSTEM. [Reçu Windows](../qualification-infra-20261210/MSI-SERVEUR-1066-SSL.md) |
| Non-régression SSL | PASS en boucle locale | 83 tests Rust, 109 contrôles du composant commercial, compilation Web et vérification navigateur du compteur. Les suites TLS Password et fabric passent, y compris le VLAN exporté par le compilateur de console. En endurance TLS de 60 s, 12 001 trames et 8 344 060 octets sont vérifiés par sens. |

Sur MSI-FRESH sans carte, la mise à niveau 1.0.64 → 1.0.66 donne le code 0 avec Secure Boot, vTPM et HVCI actifs. Le MSI exact et le binaire installé passent la révocation en ligne sous LocalSystem. L’API de gestion confirme la neutralité et refuse la lecture anonyme de la configuration par HTTP 401. SRV‑25 conserve la 1.0.65. Le débit physique et le compteur sur un pont en trafic restent à mesurer. [Mise à niveau native, commit `00a14182`](../qualification-infra-20261210/MSI-SERVEUR-1066-SSL.md)

Les reçus d’extraction, des tables MSI et des audits sont conservés dans `.codex/builds/server-msi-1.0.66/`. Les sorties de non-régression TLS de ce passage sont conservées dans `.tmp/campaign-1210/server1066-tls-regression.log` et `.tmp/campaign-1210/server1066-tls-soak-60s.log`.
