# Consolidation SSL et site-à-site — 3 décembre 2026

## Verdict

**NO-GO de qualification VPN complète.** Les commits livrés sont intégrés dans main, les contrôles communs passent et deux MSI consolidés internes sont reconstruits et signés. Les scénarios natifs bloqués ne sont pas remplacés par des fixtures ou un contrôle de signature.

| Livrable | Source | État |
|---|---|---|
| SSL livré par Galileo | 963b3968, fusion b1a03f4c | Code intégré ; client corrigé non testé sur clone sain |
| Site-à-site livré par Turing | 9d2f5c0a, fusion 4ddddd28 | Code mono intégré ; premier tunnel et trafic inter-LAN non qualifiés |
| Serveur consolidé 1.0.62 | 4ddddd289aba064e0725ce4e91acf96f1449082c | Signé, extrait et audité ; non installé |
| Client consolidé 1.0.20 | même commit | Signé, extrait et audité ; non installé |

Le seul conflit de fusion concernait le script MSI serveur. Les deux modes LAB conservent leurs branches, versions, sorties et gardes propres ; leur activation simultanée est refusée. Le mode normal reste réservé à main. Les quatre fichiers C# multi-sites non commités et le registre CNG expérimental de Turing restent dans son worktree et ne sont pas inclus dans les MSI consolidés.

## Artefacts internes

| Paquet | SHA-256 |
|---|---|
| Kermaria-VPN-Server-1.0.62-x64.msi | 908294ED0C01C222E98254476BCA1A27791B308A47466FAFB627BBA75C0CCFBC |
| Kermaria-VPN-Client-1.0.20-x64.msi | F0A87F619CA2091023633343AC39E1A03316661A65952279AD98B263AE29C6EE |

Classification : **RECETTE_INTERNE, non distribuable commercialement, qualification NO-GO**. Le certificat courant du propriétaire est utilisé selon DECISIONS.md ; aucune nouvelle ancre de confiance n'est ajoutée. Authenticode et Microsoft signtool verify /pa /all passent. Les paquets ne sont pas horodatés et ne sont pas déployés par cette consolidation.

Le payload serveur contient 2 392 fichiers plus les deux manifestes : **2 394 associations ID/chemin/SHA-256 vérifiées** après extraction. Le client contient **1 118 associations vérifiées**, sans absence, ajout ni divergence. Les audits internes après signature retournent PASS avec zéro finding pour les deux payloads et leurs maintenances. Ils exemptent seulement les zones de certificats et identifiants de signataire vérifiés. L'audit commercial strict reste distinct ; l'exception interne ne neutralise pas la recherche de références dans le produit.

La première extraction serveur lancée parallèlement à celle du client a échoué avec MSI 2214 (_ForceCodepage.idt). Le rejeu séquentiel, sans modifier le MSI, a réussi. Le mécanisme précis de ce premier échec n'est pas attribué. WiX 5 émet aussi l'avertissement historique WIX1059 sur MsiLockPermissionsEx ; le contrôle des tables brutes passe pour le 1.0.62. **Aucune ACL réellement installée n'est déduite du contrôle statique.**

## Contrôles communs

- Rust serveur avec lab-tools : **78 PASS, 0 échec**. Rust switch/IPsec : suites exécutées avec --locked --offline, zéro échec. Les sorties détaillées sont archivées avec les preuves.
- Compilation C# API et client ; CommercialPolicyAuthoring.Tests : PASS sur parent de fixture protégé, validateur API injecté. Le client principal compile avec deux avertissements CS7022 liés aux points d'entrée des projets de test L3, sans erreur.
- Fixtures client DHCP/propriété/restitution, reconnexion Password, L3, politique machine et arrêt administré : PASS. Ce sont des composants ou doubles, pas une recette VPN native.
- Broker : compatibilité JSON, quotas, révocation d'un lot mixte pendant une résolution différée et contention des huit permis : PASS sur fixtures.
- TypeScript/Vite, gardes MSI fusionnées et contrat LAB-SSL : PASS. Audit de signature PE : 10 tests PASS ; CMS détaché : 9 PASS ; cartes de payload : 10 tests client et 15 serveur PASS.
- Revue ciblée review-agent des contrats communs de signature, filières MSI et alignement de politique IPsec : **No findings.** Cette revue ciblée ne constitue pas un audit exhaustif de sécurité du dépôt.

Les contrôleurs d'extraction LAB existants ont été paramétrés pour les versions consolidées et le paquet générique, en conservant leurs paramètres LAB par défaut. Ce changement d'outillage postérieur au build ne modifie aucun binaire fonctionnel ; le commit source des MSI reste 4ddddd28.

## État natif et dépendances

- SSL-P0 : serveur 1.0.55 LAB, services observés actifs, politique moteur r5 et reçu inchangés après mise à niveau native code 0 ; GET sans session refusé 401. Trafic et rollback sur erreur restent non testés. Voir [UPGRADE-SERVER-155](../ssl-vpn-final-20261202/UPGRADE-SERVER-155.md).
- Client SSL incident conservé avec ses preuves et checkpoints. Clone KVP-SSL-P0-CLIENT-CLONE, GUID 371a79f4-724c-47d5-ba99-501df8ea3db9, laissé sans réseau au dernier relevé. Généralisation/identité, TAP puis retest OFF et reconnexion attendent la préparation humaine.
- Banc IPsec : passerelle Windows au dernier MSI installé 1.0.58 LAB ; Secure Boot/HVCI observés actifs à cette version. Pair Linux et deux clients LAN isolés conservés. Aucun SA ni trafic site-à-site qualifié. Les paquets 1.0.60/61 puis le consolidé 1.0.62 ne sont pas installés.
- Les compteurs de campagne SSL 0/212 et IPsec 3/50 gardent leurs versions et preuves propres ; ils ne sont pas transférés aux paquets 1.0.20/1.0.62. La coexistence native SSL/site-à-site est **NOT RUN / BLOCKED**.

Réponses déjà demandées au propriétaire : préparer le clone Windows/TAP ; arbitrer le contrat signé routes/DNS L3 Password ; vérifier la copie WinRM 1.0.60 déconnectée sans copie concurrente ni modification d'ACL ; fournir un témoin préexistant, indépendant et authentifiable de fraîcheur du journal IPsec, ou confirmer son absence. Aucun journal n'est réinitialisé, remplacé ou restauré.

Après réponse : recontrôler identité/isolation, reprendre par les parcours autorisés, installer les candidats appropriés, puis observer OFF/restitution/reconnexion SSL et IKEv1/CHILD + trafic LAN-A↔LAN-B + refus. Certificats, multi-tunnels, renouvellements, résilience, maintenance complète et coexistence gardent leurs critères propres.

Les worktrees restent nécessaires aux WIP et à la reprise de qualification ; ils ne sont pas supprimés. Les cinq modifications locales de main ont été préservées dans le stash nommé supervisor-preserve-main-preexisting-20261203 avant fusion ; leur remise en place et le nettoyage des caches sont contrôlés séparément. La production, les Livebox, les V213 et les services VPN tiers ne sont pas modifiés par l'intégration.

## Contrôle de fin de lot

Les cinq modifications utilisateur sont réappliquées : comparaison des ajouts/retraits de chaque patch identique à l'état préservé. Les quatre fichiers hors PROJECT_STATE retrouvent leur SHA-256 initial ; deux fins de ligne ont été remises dans leur format original après normalisation Git. PROJECT_STATE inclut également les nouvelles sections commitées de consolidation. Le stash reste conservé comme recours. Voir preservation-after.json.

Le tableau SRV-09 et sa source publiée sur le chemin déjà autorisé retournent HTTP 200 depuis RDC-07. SHA-256 servi : ede9f2d72dbe428b9c1f9e9f9b6aa6773254fdcfd28fccde01a6c08bc49258d8. Les lignes étrangères aux deux chantiers sont préservées ; aucun port ni configuration d'accès nginx n'est modifié. Un lien de bilan non servi par l'allowlist existante a été remplacé par le lien de source déjà autorisé, sans élargir cette allowlist.

Les audits commerciaux stricts relèvent 50 correspondances client et 86 serveur, uniquement de catégories personal_domain et personal_host. Les audits internes des mêmes octets passent avec zéro écart après vérification des zones cryptographiques autorisées ; aucun PASS commercial n'est revendiqué.

Le retrait du cache propre à cette consolidation, 7 767 467 101 octets logiques / 18 776 fichiers, a été rejeté avant lancement par le contrôle automatique avec le seul motif « blocked by policy ». Il reste sous .codex/builds/integration-20261203-ca759b1f ; aucune autre méthode n'a été tentée et une demande humaine précise a été transmise. Les MSI et preuves uniques sont conservés hors de ce cache. Le nettoyage initial de 75,59 Go reste une mesure datée ; les reconstructions ultérieures ont consommé de l'espace et le volume C: dispose d'environ 150,83 Go libres au relevé de fin d'opération. Ce chiffre n'est pas un gain Veeam.
