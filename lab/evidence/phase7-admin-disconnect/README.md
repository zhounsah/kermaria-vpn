# Déconnexion ciblée intégrée — LAB_ONLY

Le 31 octobre 2026, le client TypeScript employé par la console a appelé l'API .NET Windows, elle-même reliée au moteur Rust sous WSL en boucle locale. Une politique Ed25519 et des certificats éphémères ont admis un client QUIC réel sur `org-lab/l2`, port 1. Aucune infrastructure HOME.BZH ni interface physique n'a été touchée.

| Observation | Résultat |
|---|---|
| Lecture de cibles, auditeur | 403 |
| Déconnexion, auditeur | 403 |
| Déconnexion administrateur | 200 |
| Nouvelle session QUIC avec la même identité et le même port | admise |
| Rejeu de la première clé et du contenu | 200, nouvelle session toujours présente |
| Nouvelle clé visant l'ancienne génération | 409, nouvelle session toujours présente |

[Résultats structurés](results.json) ; [script du client Web HTTP](../../tester-deconnexion-client-web.mjs). Les jetons, certificats, clés privées, journaux temporaires et générations ne sont pas enregistrés dans ces résultats. L'API, le moteur et les clients ont été arrêtés après le test. Le scénario utilise les fonctions `sessionTargets`, `disconnectSession` et `loadDashboard` de la console ; il ne simule pas un clic ni ne vérifie le rendu navigateur. Après cette campagne, l'enregistrement explicite du port et de la génération dans le journal moteur a été ajouté ; le test multiprocessus a été relancé et vérifie cet enregistrement. La persistance du rejeu après redémarrage et la fermeture QUIC sont vérifiées séparément par `disconnect_is_generation_bound_durable_and_closes_real_quic`.

Pour rejouer : compiler les binaires Linux et l'API, créer une fixture via `lab/linux/generer-identites-lab.py`, démarrer moteur et API sur leurs ports loopback avec des jetons LAB_ONLY distincts, puis admettre `client-a` et garder son entrée standard ouverte. Fournir au script `KVPN_TEST_ADMIN_TOKEN`, `KVPN_TEST_AUDITOR_TOKEN`, `KVPN_TEST_WSL_FIXTURE` et `KVPN_TEST_WSL_BINARY` ; il lance une seconde sonde pour vérifier la reconnexion. Aucun fichier ou configuration de production n'est nécessaire.
