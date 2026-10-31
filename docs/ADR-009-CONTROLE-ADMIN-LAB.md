# ADR-009 — Première commande administrative du moteur LAB_ONLY

Statut : **mise en œuvre limitée et testée sous Linux**, 31 octobre 2026. Cette ADR ne qualifie ni un plan de contrôle produit, ni une interface physique.

## Répartition des autorités

La politique Ed25519 v2 reste l'unique autorité pour les certificats clients, les ports, les MAC, les ACL et les interfaces du routeur. Un journal de contrôle distinct est l'autorité locale des **hubs L2 vides** créés par l'administration. Il n'autorise ni connexion, ni port, ni bridge. Le serveur refuse de démarrer si un hub du journal entre en collision avec la politique signée ; lors d'une révision, le fabric et le routeur candidats ainsi que tous les hubs du journal sont validés sous le verrou moteur **avant** l'avancement durable de la révision. Un test multiprocessus prouve qu'une collision est refusée puis qu'une correction utilisant le même numéro peut être appliquée.

## Chemin de commande et reprise

La console Web transmet la création à l'API .NET, qui exige le rôle administrateur, une organisation imposée côté serveur, un motif et une clé d'idempotence. L'API utilise un jeton de commande moteur distinct du jeton de lecture. Le serveur Rust écoute exclusivement sur loopback, revalide jeton, organisation, taille, identifiant, empreinte du motif, clé et quota avant d'écrire un enregistrement JSONL séquencé et chaîné par SHA-256. Le fichier est verrouillé sous Unix et synchronisé **avant** l'application du hub vide en mémoire. Au démarrage, le journal est vérifié et rejoué avant l'annonce READY ; une entrée tronquée ou modifiée est refusée. Une réponse perdue peut être rejouée avec la même clé et le même contenu ; une clé réutilisée avec un contenu différent donne 409. Si l'application mémoire échoue après l'écriture, le contrôle est empoisonné et refuse les opérations jusqu'à reprise.

La [preuve intégrée Web → API → moteur](../lab/evidence/phase5-admin-integrated/README.md) observe 201, reprise 200, conflit 409, auditeur 403, hub à zéro port et reconstruction après redémarrage avec politique routée signée. L'interface français/anglais est vérifiée. Les tests .NET et Rust couvrent également les refus et corruptions du journal.

## Limites et suite

Le journal de contrôle n'est pas authentifié contre un administrateur du système capable de modifier ou restaurer son contenu. Un verrou local ne constitue pas un quorum ou une source de vérité multi-instance. Le stockage Windows n'est pas développé. Il n'existe pas encore de suppression, de promotion d'un hub vide vers un hub de politique, d'activation de port, de gestion des ACL, de déconnexion administrative de session ou de compteurs de trafic. Ces opérations nécessiteront un contrat versionné, une autorisation côté moteur, un audit durable, une transition cohérente avec la politique signée et des tests de reprise après panne. Aucun endpoint de commande ne doit pouvoir cibler une carte physique ou un VLAN de production.
