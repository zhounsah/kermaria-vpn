# Kermaria VPN 0.8.1.2 — qualification PnP multicycle sous Windows

Date de contrôle : 2026-11-13 18:13:16 (Europe/Paris).
Branche de travail : fix/rc1-pnp-multicycle-20261113.
Base source : codex/rc1-pnp-recovery-20261113, 735520c4.
Périmètre : LAB_ONLY, les VM NDIS080 Windows A et B de KERMARIA-SRV-01.

## Verdict

**PASS natif sur le scénario PnP contrôlé : 3/3 cycles complets.**
**PARTIAL global** : débit 60-62 Mb/s non démontré non-régressif,
tests natifs négatifs/renouvellements KVR1 pair à terminer,
signature Microsoft du miniport non disponible.

Pilote Windows A chargé : KermariaVpn.sys 0.8.1.2,
SHA-256 A56EE28A7FBD460F80F081732775588FD98C1B7268EBC9A1CBF0AC4BED3FFE63.
Agent Windows A :
SHA-256 67E5AAEE0BAED838B8E54FE3D00F90D5E823F48BE318CA07BFD019390E2DE2A3.
Signature de la recette LAB : Valid sur Windows A, RemoteSigned,
SHA-256 F737FBFFFB567F7904682D28B4B430963090B6FBD7A09F610BDBD7ABD16963EE.
Source de la recette : lab/rc1-pnp/Test-Recovery-Multicycle-R4.ps1,
SHA-256 2922F012F3330A9F63CB8B35C596E9A6D3ACA50CB3C297D27F480C3DC13A7BC7.

## Préalables et méthode

- Windows A sous Driver Verifier (masque 0x001209bb).
- Service KermariaVpnTunnel PID 8076, démarrage inchangé pendant
  toute la campagne ; aucun redémarrage de service.
- Chaque cycle : TCP positif 4 s avant retrait PnP, pnputil
  disable/enable ROOT\NET\0000, preuve de retrait de l'état Connected,
  nouvelle session, PnP code 0, IP 192.0.2.10 Preferred, 5 pings,
  puis TCP 15 s dans chaque sens.
- Les tests iperf3 interrompus utilisent 5201, 5203 et 5204
  (un serveur dédié par cycle). Les contrôles post-reconnexion utilisent
  5202, un serveur jamais interrompu.
- Les sorties du cycle et audits d'échec iperf3 sont enregistrés sans
  sérialiser des objets Windows complexes. Le verdict est borné ;
  l'extraction d'événements est séparée du chemin critique.
- Une particularité de Windows PowerShell 5.1 a été constatée :
  Start-Process laisse parfois ExitCode à null malgré une fin et
  un résultat iperf3 JSON valide. L'acceptation exige donc la fin
  du processus dans le délai, un JSON sans erreur et plus de 64 KiB
  effectivement reçus ; elle ne prétend pas connaître un code 0
  lorsque celui-ci est indisponible.

## Trois cycles natifs complets

| Cycle | Reconnexion | Pings | TCP A vers B | TCP B vers A | Tentatives |
| --- | ---: | ---: | ---: | ---: | --- |
| 1 | 1457,69 ms | 5/5 | 204 734 464 octets | 106 561 536 octets | 1 par sens |
| 2 | 1501,12 ms | 5/5 | 204 734 464 octets | 116 391 936 octets | 1 par sens |
| 3 | 1541,76 ms | 5/5 | 192 806 912 octets | 110 231 552 octets | 1 par sens |

À chaque cycle, SessionId final différent du précédent ; aucune
quarantaine persistante ni faux Connected validé pendant retrait.
Après campagne : L2 Connected, service PID 8076, PnP code 0,
Driver Verifier actif, ping vers B 3/3.

Le résultat natif du runner est :
CANDIDATE_REQUIRES_CORRELATED_PEER_KVR1_AND_VERIFIER_REVIEW.
Ne pas le transformer en qualification générale de distribution.

## Performances : régression potentielle

- 60 s descendant (runner, après cycles) :
  466 485 248 octets, 62,1815819 Mb/s.
- Répétition descendante 60 s sans nouveau PnP :
  452 722 688 octets, 60,3534067 Mb/s.
- Référence historique 0.8.1.1 Windows A :
  médiane d'environ 95,60 Mb/s sur un autre lot de test.
  Cette différence est répétée ici, mais l'équivalence des charges,
  du CPU, du réglage Verifier, du pair et du banc doit être démontrée
  avant de l'attribuer au correctif noyau.

## Nettoyage ciblé et conservation

Sur B : les quatre processus serveur iperf3 du lot ont été arrêtés
et leurs règles TCP 5201/5202/5203/5204 ont été retirées.
Aucun autre service, VLAN ou interface n'a été modifié.
B reste Connected ; A reste Connected avec le pilote signé LAB.
Les logs originaux des échecs précédents demeurent dans les VM.

Preuve ZIP de 23 fichiers :
lab/evidence/rc1-pnp-multicycle-20261113/native-rc1-r08-evidence.zip
SHA-256 1BF7497011FCB99E0201090CFBB56EEAED5B053E9BDAD1826C4A25151C5FD8F1.
Contient résultat intégral, checkpoints, pnputil, progression TCP,
mesure 60 s initiale, répétition 60 s et état final du miniport.

## Suite à confier à Codex

P0 : mesurer et diagnostiquer les 60-62 Mb/s en comparaison strictement
contrôlée avec 0.8.1.1 : ordonnanceur TX/RX, ring, batching,
interruptions, CPU et options iperf3, tout en conservant les sécurités.
P1 : corréler côté pair les KVR1 et KVX1, mener les sondes négatives
natives sous le SID du service et vérifier les événements Verifier/bugcheck.
Ne pas fusionner le pilote dans la branche RC1 produit avant ces gates.
La signature de distribution Microsoft reste un chantier distinct.