> ARCHIVE : le plan de référence actuel est [PLAN_AVANCEMENT_KERMARIA_VPN.md](PLAN_AVANCEMENT_KERMARIA_VPN.md). Les dates et statuts ci-dessous restent historiques.

> MISE A JOUR PKI 14/11/2026 09h14 CET — SRV-22 CRL base 3 mois (NextUpdate 14/02/2027 21h19), delta 1 mois (NextUpdate 14/12/2026 21h19). LDAP SRV-17/18/19 et deux invites KVP verifies. Voir le rapport dans le depot principal docs/RESULTAT_ADCS_CRL_20261114.md. Les anciennes echeances CRL mentionnees plus bas sont historiques ; NE PAS modifier la CA pendant la recette SSL/TLS.

# Kermaria VPN — plan d'exécution et économie de tokens (14 novembre 2026)
Base de travail : feat/ssl-tls-primary-20261114 @ 1a6bfdb8.
Document de pilotage de la nuit. Il ne remplace pas les preuves ni AGENTS.md.
Décision : TLS 1.3/TCP 443 mTLS est le transport principal. QUIC reste conservé et gelé. La phase 10 NDIS/WDK reste suspendue. Pas de production.

## Position réelle au départ
- Tests unitaires/loopback : Rust 197 PASS (4 ignorés), 13 TLS sockets PASS, 7 serveur/fabric PASS, Web 67/67 PASS ; builds Rust et agent Windows PASS.
- Windows NATIVE E2E : NON QUALIFIÉ. Aucun débit VPN Windows ni bascule HA réseau vérifié avec le nouveau transport.
- LAB SRV-01 : 4 VM KVP sur vSwitch privé KVP-SPEED8, toutes Running, chacune avec 1 checkpoint (vérifié 14/11 00:34 CET).
- Politique Rust publique : rev2 expirée et client révoqué ; aucune rev3 autorisée confirmée ; fixture rev7 non valable pour l'admission réelle.
- AD CS sur SRV-22 : CRL base 1 semaine, delta 1 jour ; service CertSvc Running/Automatic ; CRLNextPublish 19/11 10:13, CRLDeltaNextPublish 14/11 10:13. Le renouvellement effectif doit rester vérifié, pas supposé. Les certificats LAB ont une échéance documentée au 18/11 vers 18:43 CET.
- Refus de suppression « blocked by policy » : définitif pour les mêmes cibles sauf changement explicite d'autorisation.

## Priorités d'exécution — ordre strict, avec poursuite des travaux indépendants
| Gate | Livrable utile | Statut initial | Preuve de sortie | Si bloqué |
| --- | --- | --- | --- | --- |
| G0 | Inventaire ciblé de version/config et banc TLS | Partiel | versions, certs publics, listener, port/ALPN et état de sécurité horodatés | utiliser sources et preuves déjà acquises ; ne pas refaire l'inventaire complet |
| G1 | TLS/TCP 443 direct utilisable côté serveur + client Windows | Loopback PASS, natif absent | négociation TLS 1.3/mTLS/ALPN et datagrammes KVP3 reconnus sur sockets LAB réelles | tests de sockets positifs/négatifs + correction du code sans prétendre E2E |
| G2 | L3 Wintun Windows + routes/DNS + trafic bidirectionnel réel | BLOCKED admission signée | IP et interface réelles, requêtes/paquets ICMP+TCP+UDP via VPN, ACL, retrait exact des routes/DNS | isoler et corriger le code, tests négatifs ; jamais fabriquer une autorisation |
| G3 | Web -> API -> Windows -> moteur, révision effectivement appliquée | PARTIAL | identité, organisation, révision, approbation par rôle, état effectif et journal cohérents | adapter le code et tester le contrat sans se substituer au signataire |
| G4 | Always On + reprise TCP | UNIT PASS, natif absent | démarrage avant session, coupure/reprise, nouvelle authentification, nettoyage OS et refus fail-closed | renforcer tests d'état/invariants sans faux « Connected » |
| G5 | L2 hubs/ACL et isolation | Fabric loopback PASS, NDIS gelé | trames Ethernet/hubs et ACL réellement observés avec pilote admis | tester fabric et clients existants sans toucher NDIS/phase 10 |
| G6 | Proxy HTTP CONNECT, puis WSS VPN données | non implémentés | proxy réel, 407/auth, TLS bout-en-bout, trafic tunnel ; WSS gestion séparé | livrer un contrat/test ciblé ; pas de promesse d'interop OpenVPN/SSTP |
| G7 | HA LAB + performances SSL | simulations seulement | 2 nœuds et témoin indépendants, quorum/fencing, failover VPN, débit RTT CPU et pertes | tester fencing, congestion, backpressure et autres composants indépendants |
| G8 | Packaging et passerelles OpenVPN/SSTP | non intégrés | installations et interop réelles, sécurité des mises à jour et pilotes | ne pas prendre ce lot avant G1-G4 avancés et les autorisations correspondantes |

## Plan de la nuit à coût maîtrisé
**Sprint A — priorité absolue : G0/G1/G2.** Corriger tout échec reproductible qui empêche TLS/TCP 443 et un essai L3 Windows autorisé. Ne pas consommer la session à relancer des essais d'admission si la politique officielle reste introuvable. Un essai d'accès autorisé, puis classement du blocage et passage au développement indépendant.

**Sprint B — si admission bloquée : G3/G4 en code et tests ciblés.** Connecter la révision Web/service au moteur réel, réparer les cas Always On de coupure et de nettoyage. Livrer commits et preuves exactes, pas de longs audits.

**Sprint C — après A/B : G5/G6, puis G7 selon disponibilité.** Continuer d'abord le flux Ethernet existant, puis HTTP CONNECT (TLS de bout en bout préservé), et WSS pour les données comme transport DISTINCT. HA isolée et banc sous pertes ensuite, sans toucher SRV-24/25. OpenVPN/SSTP en backlog tant que le SSL natif ne passe pas.

## Règles anti-gaspillage obligatoires
1. **Pas plus de deux sous-agents simultanés** ; périmètres et fichiers disjoints. Orchestrateur intègre, mesure et tranche. N'ouvre pas un 3e agent pour relire un rapport.
2. **Une lecture ciblée par sujet** : examiner seulement fonctions, diffs et tests impactés ; ne pas relire l'intégralité des historiques et 300 Ko d'ETAT_IMPLEMENTATION à chaque lot.
3. **Test ciblé à chaque correction** : cargo test sur crate/test modifié, dotnet test sur projet concerné ou npm test si Web touché. Tests workspace complets et build global **une fois avant le bilan final**, et seulement si les sources ont changé depuis la dernière campagne complète.
4. **Deux tentatives substantielles maximum sur le même refus non modifié** : si blocage d'autorisation/signature/identifiants persiste, ne pas répéter sous un autre canal. Enregistrer BLOCKED et passer au prochain gate indépendant.
5. **Zéro compilation/benchmark sans hypothèse** : noter le défaut et le résultat attendu avant l'essai. Ne pas répéter un succès inchangé uniquement pour un log supplémentaire.
6. **Réutiliser caches et preuves existants** ; ne pas purger target/node_modules, ne pas installer de nouvel outil pour résoudre un problème déjà mesurable. Ne pas poursuivre les suppressions refusées.
7. **Sortie concise pour la session** : statuts par gate, commits, lien relatif vers preuves, blocage déterminant et prochaine action. Pas de dumps massifs de logs ni de boucles de commentaires d'avancement.
8. **Pas de clôture artificielle** : PASS_LOOPBACK, PASS_UNIT, PASS_NATIVE_E2E, BLOCKED_EXTERNAL, PARTIAL et NOT_TESTED sont des verdicts différents.

## Résultats minimum recherchés en fin de nuit
- Un avancement de code concret et un commit sur G1 ou G3/G4, avec tests ciblés PASS.
- Une tentative de qualification native de G1/G2 seulement si autorisée et techniquement faisable, avec preuve ou blocage unique daté.
- Une matrice des gates actualisée en moins d'une page, avec preuves et différences depuis le commit de départ.
- Aucun changement QUIC, phase 10, production ou sécurité hors périmètre.
