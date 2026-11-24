# Candidat serveur 1.0.32 — contrôle de la signature

Le 25 novembre 2026, poste de développement, sources `486e057d` sur `main`.

| Contrôle | Résultat |
| --- | --- |
| Archive de référence | `PASS` · SHA-256 `BA9F85C326EFCB5234D0AF3BE11AD82068CFC0CF27909E1D564A54C3E25F1F06` conforme à la provenance du MSI interne 1.0.31. La signature CMS détachée est lisible et sa vérification cryptographique réussit. |
| Signataire des derniers MSI internes | `FAIL` pour la neutralité · Certificat avec clé privée disponible et signature du MSI serveur 1.0.31 valide. `Get-KermariaCodeSigningCertificate` identifie un marqueur d'environnement dans la chaîne de distribution. |
| Second certificat candidat disponible dans le magasin utilisateur | `FAIL` · La chaîne ou sa révocation ne peut pas être validée par le contrôle existant. Le magasin machine ne présente aucun certificat de signature de code valide avec clé privée disponible. |
| Construction 1.0.32 | `BLOCKED_EXTERNAL` · `Build-Msi.ps1` s'arrête avec le code 1 au contrôle du certificat. Le dossier de travail prévu est absent. La recette native sur ce candidat reste `NOT_TESTED`. |

L'audit intégral du payload interne 1.0.31 a retrouvé les marqueurs dans la signature CMS du manifeste et dans 32 binaires. Une lecture diagnostique des en-têtes PE de ces binaires a localisé toutes les occurrences binaires de ces marqueurs dans la table de certificats Authenticode. Cette analyse porte sur l'ancien payload et les marqueurs contrôlés. Le contrôle de neutralité porte toujours sur l'artefact complet, signatures comprises.

L'entrée requise pour reprendre la filière est un certificat de signature de code autorisé, avec clé utilisable, chaîne approuvée, révocation en ligne vérifiable et identité de distribution neutre. L'archive d'origine et le dernier MSI interne restent disponibles pour la reprise.
