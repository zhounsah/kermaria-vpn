# Preuves du lot multiprotocole — 13 novembre 2026

État et limites : [rapport](../../RAPPORT_MULTIPROTOCOLE_20261113.md). Contrat public de service : [sessions](../../CONTRAT_SESSIONS_MULTIPROTOCOLE_20261113.md).

## Référence finale

- Code exécuté : `e37770823a3820cdfea0ec31ad77b5d0e6756d93` ; version informative enregistrée dans `native-final-binaries.json`.
- `native-final-collect.json` contient les sorties réellement acquises sur les deux invités Windows et leur état final. Aucun résultat client ou serveur n'est construit par le validateur.
- `native-final-validation.json` contrôle deux cycles WireGuard, pings dans les deux sens pendant la durée des sessions, refus de SID/organisation/protocole, retrait du droit signé, configuration/retrait DNS et absence des adresses/routes du banc après fermeture.
- `stage.json` contient les empreintes du paquet effectivement transféré et de la DLL WireGuard officielle, vérifiée signée `Valid` dans chaque invité.
- `source-manifest.json` inventorie les empreintes des sources modifiées par rapport à la base `3fb95089`. Le commit de clôture ajoute uniquement des outils de vérification, documents et preuves.

## Catégories à distinguer

Les fichiers `*-tests.txt` décrivent leur nature : contrôles sur fixtures, API Windows sans paquet, ou DPAPI réel avec fournisseurs simulés. Leur succès ne prouve pas une connexion VPN. `service-build.txt` et `lab-build.txt` prouvent la compilation, pas la connectivité.

La preuve native finale est limitée au chemin client `NativeClientSession` avec autorité de banc LAB_ONLY et au moteur officiel de passerelle WireGuard. Elle ne couvre pas l'authentification Kerberos réelle, les nouvelles façades Host/WFP en service, un MSI ou l'interface utilisateur. Le test DNS applique et retire une configuration IPv4 ; il ne prouve pas une résolution de nom.

`native-initial-*` et `native-before-dns-*` conservent des observations intermédiaires antérieures au dernier correctif DNS. Elles ne sont pas agrégées dans le résultat final. Le manifeste `native-before-dns-binaries.json` décrit l'ancien code `15117bef` ; il n'est pas le manifeste de la dernière recette.

## Coexistence et retrait

`native-preflight.json` / `native-postflight.json` sont des inventaires en lecture seule. `network-preservation.json` contient aussi des comparaisons **fausses** pour le baseline global du client : un travail concurrent a ajouté deux services et modifié l'interface préexistante 20 vers `10.254.88.2/30`. Ces éléments ne sont pas supprimés par le lot. Le rapport décrit les différences et ne revendique pas un environnement entier inchangé.

`cleanup.json` constate le retrait des seuls répertoires et ressources propres aux deux invités. Le stage de transfert sur l'hôte est aussi retiré par le script. `local-cleanup-plan.json` et `local-cleanup.json` recensent 53 répertoires temporaires .NET/application supprimés sous le seul worktree ; 363 822 333 octets logiques. Le delta du volume C: mesuré est de +366 743 552 octets, observation soumise à l'activité concurrente du volume, pas une attribution exclusive.

`source-preservation.json` conserve l'état des checkouts principal et source. Les modifications locales préexistantes n'ont pas été incorporées ou nettoyées. Aucun identifiant, clé privée ni configuration de secret n'est inclus dans ces preuves.

Vérification de cohérence hors ligne :

```powershell
python lab/native-protocols/validate_multiprotocol_proof.py --evidence docs/evidence/multiprotocol-20261113/native-final-collect.json --output docs/evidence/verification-multiprotocol-nouvelle.json
```
