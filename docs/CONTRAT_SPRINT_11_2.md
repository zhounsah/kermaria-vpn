# Contrat commun Sprint 11.2 — L3, routes/DNS et adaptateurs LAB_ONLY

Base Git : fin du Sprint 11.1. La phase 10E reste suspendue. Ce contrat amorce le lot E05+G04 puis D02 de la [feuille de route](ROADMAP_FONCTIONNELLE_APRES_MVP_20261104.md) sans prétendre clore le Sprint 11.1.

## Autorité et données

- Seule une révision de politique Ed25519 effectivement chargée par le moteur peut autoriser un hub L3, ses préfixes IPv4, ses ACL et ses ports. Une proposition Web ne configure jamais directement le routage moteur.
- Un `NetworkChangeSet` Windows porte `profileId`, `sessionGeneration`, `adapterIdentity` et les changements précis de routes IPv4 et DNS split tunnel. Il ne s'applique qu'après confirmation de session `Connected` par le service. La déconnexion, la perte de session et le redémarrage doivent pouvoir réconcilier puis annuler les changements dont ce service est propriétaire.
- Les routes sont des préfixes IPv4 explicites, avec passerelle/ifIndex liés au miniport sélectionné. Refuser `0.0.0.0/0`, les préfixes qui débordent le périmètre approuvé, les conflits non résolubles et tout changement d'interface physique de production. Les règles DNS sont limitées aux suffixes approuvés et aux serveurs désignés. Pas de DNS global implicite.
- L'application répétée d'un même `NetworkChangeSet` est idempotente. Le rollback enlève uniquement les objets encore identiques à ceux posés par le service, puis restaure exactement les valeurs préexistantes qu'il avait modifiées. Si une mutation externe empêche un rollback sûr, conserver la trace et exposer l'échec, sans annoncer `Disconnected` propre.
- Plusieurs adaptateurs exigent une identité PnP stable, MAC distincte et profil assigné sans ambiguïté. L'absence, le doublon ou le changement inattendu de miniport doit refuser la connexion. Aucun bridge physique ni VLAN de production.

## Preuves exigées

Tests négatifs tenant/ACL/politique pour L3, doublons et collisions d'adaptateurs, interruption entre application et commit du journal, application répétée, déconnexion et rollback partiel. Les tests sur doubles démontrent le comportement du code, pas les modifications réelles de la table de routage ou de DNS Windows. Pour déclarer GO : deux subnets privés isolés, trafic L3 Windows observé via le VPN, DNS split tunnel réellement observé et état OS exact après déconnexion, puis essai multi-miniports PnP et rollback. La campagne native 10E ne fait pas partie de ce sprint.
