# WFP — backend réel et recette native ciblée PASS

API `WindowsWfpBackend.CreateBaseline`, `Bootstrap`, `Permit`, `ReadStatus/Inspect`, `InspectFilters`, `PurgeBaseline` ; appels réels Fwpm Add/Get/Delete transactionnels, provider/sublayer et deny persistants, permits dynamiques, collisions/objets modifiés refusés, DACL privées et reçu copié avant purge. Audit ETW sans secrets.

Preuve 10/11 21:12–21:13 Paris KVP-WIN-GW/SRV01 : .1 2/2, .3 0/2 avec 6 permits conformes ; kill PID5648 -> 6 permits absents, 3 deny/provider/sub intacts, .1/.3 0/2 ; purge exacte -> tous objets absents et .1/.3 2/2. Collision+abort natifs PASS. Hashes DLL invité/publication identiques. Défaut INDEXED0x40 corrigé après observation native et confirmation SDK.

LUID + principal certificat + CheckBinding attestés par caller, jamais identité déduite du /32. Bootstrap distinct : seule passerelle native déclarée TCP5093, avant grant données, TTL1min ; Permit TTL5min et révocation100ms. Plan parent sous-blocs RAS/WG disjoints hors legacy/30 ; NAT inchangé.

Preuves : Tests/evidence-20261110/summary.json et final-*.jsonl. Limites : ICMP inbound réellement exercé, IPFORWARD seulement Add/Get ; fixture LAB autorisation, pas authentification Kerberos/mTLS réelle ; bootstrap5093 seulement tests locaux ; pas BFE/reboot/IPv6/production. RRASIPv4-only et peer WG IPv4 au caller.

Purge WFP confirmée. Retrait des 2 tâches manuelles de recette demandé à Carson après erreurs transitoires PowerShell Direct ; leurs fichiers/preuves sont conservés. Carson reprend arrêt normal WG et retrait alias. Code non commité, scope limité aux deux projets et doc.
