# Kermaria VPN — clôture technique des phases 11 et 12

> **Priorité actualisée au 14 novembre 2026 :** voir [la décision SSL/TLS](REORIENTATION_SSL_TLS_20261114.md). La qualification prioritaire 12.1 porte désormais sur TLS 1.3/TCP 443 ; le développement QUIC est suspendu et ses anciennes preuves ne valident pas TLS. Les constatations du 13 novembre ci-dessous restent historiques ; aucune clôture native n'est ajoutée par cette réorientation.

**Contrôle : 13 novembre 2026, Europe/Paris.** Statut global : **NO-GO de recette native, phases 11/12 PARTIAL**. Le présent document ne constitue pas une clôture de phase.

## Décision de sécurité

La phase 10 est suspendue : aucun pilote, NDIS, WDK, signature Microsoft, IOCTL ni recette PnP ne sont modifiés par ce chantier. La production HOME.BZH, SRV-24/25, les VLAN, GPO, AD et SoftEther restent inchangés. Le refus historique du véritable signataire Rust rev3 ne doit pas être contourné par un autre compte, programme ou hôte.

## Prévol réellement exécuté

Script : lab/s11-s12-finalisation/Read-KvpNativePrerequisites.ps1.
Preuve JSON : lab/evidence/s11-s12-native-readiness-20261113/hyperv-prerequisites.json.

Source de la preuve : exécution du script en **lecture seule** par le connecteur autorisé sur KERMARIA-SRV-01. Le script vérifie le nom de l'hôte, les identifiants immuables des VM, leur état, leurs checkpoints et la nature de leurs commutateurs Hyper-V. Aucun démarrage de VM, changement réseau, checkpoint, certificat ou clé privée n'a été créé.

| VM de qualification | État | Réseau Hyper-V | Checkpoints | Verdict infrastructure |
| --- | --- | --- | ---: | --- |
| KVP-MANAGED-CTRL-LAB | Running | KVP-SPEED8, Private | 0 | BLOCKED : aucune reprise préparée |
| KVP-SPEED8-CLIENT-20261110 | Running | KVP-SPEED8, Private | 0 | BLOCKED : aucune reprise préparée |
| KVP-SPEED8-SERVER-20261110 | Off | KVP-SPEED8, Private | 0 | BLOCKED : serveur arrêté et aucune reprise |

Les trois VM correspondent bien aux VMId attendus. L'absence de checkpoint est constatée ; même un checkpoint présent ne prouverait pas une restauration réussie. Les identités mTLS, certificats/CRL/CDP, politiques actuellement appliquées et journaux du moteur ne sont **pas vérifiés**. Une tentative de PowerShell Direct vers le client Speed8 a reçu « informations d'identification non valides ». Aucune réinitialisation ni récupération de secret n'a été tentée.

La mémoire et le stockage de l'hôte ont été relevés sans effet de bord : environ 48,34 Gio de RAM disponibles au moment du contrôle et de l'espace libre sur les volumes. Cela n'autorise ni redémarrage ni checkpoint sans retour arrière effectivement planifié.

## Gates de clôture obligatoires

| Lot | État du code | Condition nécessaire à un PASS natif |
| --- | --- | --- |
| **11.1** Administration Web/enrôlement | Tests locaux, défense contre import tardif et révision concurrente : PASS code | Commande d'approbation sous rôle autorisé, même machine/enrôlement/révision dans Web, Control API, service Windows, accusé d'application et moteur |
| **11.2** L3/multi-adaptateurs/routes/DNS | Rollback fail closed sur état de propriété inconnu : PASS code | Deuxième Wintun identifié ; route IPv4 privée issue d'une politique signée actuelle, trafic IP observé, DNS split tunnel appliqué puis retiré sans affecter règles/routes étrangères |
| **12.1** Protocoles | Choix unique par connexion et preuve native liée au protocole : PASS code | QUIC, WireGuard, IKEv2 et L2TP/IPsec uniquement déclarés utilisables sur preuve de négociation et trafic réels, sans repli implicite |
| **12.2** Always On | Superviseur, TLS 1.3 et nettoyage à l'arrêt : PASS sur doubles et build | Autorité indépendante, confiance ancrée hors journal local, démarrage machine avant session, reprise coupure réseau, révocation/expiration, état OS réellement Connected et nettoyage natif exact |
| **12.3** HA | 20/20 tests locaux de fencing/quorum : PASS LAB | Deux instances et témoin indépendants, perte de quorum, absence démontrée de double propriétaire, fencing externe vérifié, bascule VPN réellement exercée |
| **12.4** IKEv2/IPsec | Contrats RAS/RRAS et validation des preuves : PASS code | IKEv2/IPsec négocié en laboratoire, SA authentifiée observable, interface/routes/trafic liés, fin de session et révocation vérifiées |

## Correction du lot de finalisation

Le superviseur Always On utilise désormais une **limite d'attente effective** pour le nettoyage d'arrêt. Auparavant le jeton de cinq secondes n'interrompait pas l'attente si le fournisseur ignorait l'annulation. Désormais l'attente elle-même est annulée à échéance ; l'instance reste bloquée et émet cleanup_unconfirmed. Un test LAB_ONLY force un fournisseur non coopératif et prouve que l'arrêt ne reste pas suspendu.

**Limite de sécurité :** une tâche de fournisseur qui ignore l'annulation peut encore agir après le retour de la méthode. L'effet OS reste donc incertain et doit être réconcilié de manière durable par le futur backend avant toute reconnexion. Cette correction n'est pas une preuve Always On natif.

Tests effectués :
- Suite AlwaysOn.Tests : PASS, y compris arrêt/nettoyage-non-cooperatif et 14 autres scénarios de contrôle/arrêt.
- Agent Release avec avertissements traités comme erreurs : PASS, 0 avertissement, 0 erreur.
- Suite Web : 66/66 PASS.
- Analyse syntaxique du prévol : 0 erreur ; refus attendu sur une machine autre que SRV-01.
- Prévol sur SRV-01 : exécuté, verdict NO_GO sans aucune mutation.

## Ordre d'exécution pour réellement terminer

1. Par le circuit d'autorisation normal, résoudre l'accès aux invités LAB, revalider les identités et le cycle certificats/CRL ; ne jamais contourner le refus du signataire rev3.
2. Préparer des points de reprise des VM LAB exactes, avec capacité et procédure de restauration vérifiées ; démarrer le serveur Speed8 uniquement pour la campagne contrôlée.
3. Qualifier 11.1 et 11.2 sur le même jeu de binaires et la même révision signée (administrateur, client, moteur, Wintun, routes et DNS).
4. Qualifier 12.2 sur le client réellement enrôlé, avec autorité de confiance, service au démarrage, coupure WAN, reprise et révocation.
5. Qualifier un protocole à la fois pour 12.1/12.4 et tester HA 12.3 sur des nœuds et un témoin indépendants. Attacher les traces de négociation, le trafic et le fencing aux identités exactes.

**Règle de clôture :** ne pas marquer les phases 11 ou 12 « terminées » tant que les critères natifs correspondants ne sont pas démontrés. Le résultat actuel des tests de code ne remplace pas ces preuves.
