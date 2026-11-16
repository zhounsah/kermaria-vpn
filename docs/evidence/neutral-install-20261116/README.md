# Installation neutre sans reçu ni domaine — preuves

Demande propriétaire du16/11 : installer les logiciels à vide, laisser le déploiement/paramétrage à l’administrateur, garder les contrôles VPN à l’activation. Source appariée **main618d912a13cdcc016d5f0debfa2594676d47d25e** ; sources produit commitées et propres, WIP utilisateur sans rapport conservé et exclu des builds (globalWorktreeDirty=true déclaré honnêtement). Aucun reset, stash ou commit de ces17 fichiers.

Le MSI n’embarque plus de garde de bascule exécuté à l’installation, ni propriété KVPRECEIPT. Il installe des services `KermariaVpnClient*` manuels arrêtés (updater désactivé), sans autorun, driver NDIS, profil, certificat, tunnel, route ou DNS créé. Les IPC, mutex UI et données sont isolés du client historique. Le service canonique utilise `%ProgramData%/KermariaVPN/Client` ; modes LAB historiques séparés. Une cible occupée n’est pas écrasée, la reprise de données exige KERMARIA_REUSE_DATA=1 ou PreserveExistingData côté serveur. Aucun changement de validation certificat/signature/CRL/droits/anti-rejeu.

## Essais réels sur cible privée hors domaine

[Prévol](host-preflight.json), [journal natif intégral](native-final.json), [état final du banc](bench-final.json). Invité WindowsServer2025 Standard26100 x64, PartOfDomain=false, identité/VMId/NIC/switch privé/checkpoint/chaîne disque vérifiés. Aucun nouveau VM ni intervention de production.

| Opération | Preuve observée |
| --- | --- |
| Client install sans reçu | msiexec0 ; cinq services arrêtés,4manuels/1désactivé ; aucune configuration créée |
| Démarrage manuel | vrais services et IPC attribué au processus SCM attendu, protégé par ACL/challenge ; profils0, étatIdle, tentative de connexion sans profil refusée |
| Client repair sans reçu | msiexec0 ; données de fixture conservées ; services arrêtés |
| Client uninstall sans reçu | msiexec0 ; services possédés absents, données conservées ; réseau et anciens services identiques |
| Serveur install sans OwnerApproval | serviceManualStopped, données absentes avant initialisation explicite |
| Serveur reprise explicitement choisie | identité/credential/historique/ACL inchangés, accès identique,401/409, refus d’écraser un service actif ; seul service de test retiré |

Wrapper natif terminé0, stderr vide. Aucun état Connected ni trafic VPN revendiqué pour ces essais de logiciel vide. Données/releases privées de qualification conservées, aucun checkpoint restauré. Contrôleur laissé Running idle, seconde VM Off. La présence de la racine après désinstallation provient de la fixture non métier de conservation créée explicitement pendant le test.

## Livrables et validation

[Hashes/provenance](artifacts.json), [publication](publication.json), [ancienne livraison archivée sans altération](previous-release-archive.json). Emplacement officiel `Releases/Kermaria VPN 1.0.0/` ; neuf fichiers, MSI et ZIP de même commit, CMS et sommesSHA256. Client **14CEF7F00D18F2FA540D8568A836C9EDE69E1C0218A10C667C166DA801C3E199**, serveur **BA9F85C326EFCB5234D0AF3BE11AD82068CFC0CF27909E1D564A54C3E25F1F06**. Sources267/149 et payload1110/1107 vérifiés ; signatures PKI interne avec chaîne/révocation contrôlées. Le MSI a perdu le binaire de garde de bascule de73Mo, non nécessaire à la copie de logiciels.

Tests locaux :12authoring (1ignoré), compilation ServiceHost, tests racine canonique vide/protocole/refus profil inconnu, vérificateur serveur et simulation de ses erreurs de signature ; [frontière sources/WIP](source-state-tests.json). [Recherche de cible occupée](target-search-test.json) et [compatibilité OS](os-test.txt) utilisent des sessions MSI restreintes, sans installation sur le PC. La compilation finale et la recette install/repair/uninstall portent sur le vrai MSI, sans transformation ni propriété de reçu.

**EMPTY_INSTALLABLE / LAB_NATIVE_PASS logiciel** ne signifie pas autorisation VPN. Pas de domaine ou reçu pour copier le logiciel ; les profils, identités, ancrages, politiques et droits sont configurés séparément par l’administrateur. Diffusion publique/signature d’éditeur public et cycle complet Windows11 restent à qualifier ; aucun PASS Win11 n’est inféré d’un Server2025. Les preuves TLS/Wintun anciennes restent attribuées à leurs sources propres. Les caches `.codex-canonical-test-artifacts` et `.codex-canonical-host-artifacts`, dont le retrait a été refusé par la politique, restent présents et ignorés sans nouvelle tentative.
