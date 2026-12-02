# Registre des décisions

Statuts : VALIDÉ (exprimé par le propriétaire), ORIENTATION (choix à qualifier), HISTORIQUE (information datée), PROPOSITION (à confirmer). Ne pas marquer une fonctionnalité validée parce qu'une orientation est approuvée.

| Date | Statut | Décision et justification |
|---|---|---|
| 13–14/11/2026 | VALIDÉ | TLS 1.3/TCP 443 prioritaire ; QUIC/UDP en pause. Coexistence avec les services existants à vérifier. |
| 18/11/2026 | HISTORIQUE | CAB KVD2 0.8.1.2 préparé mais non signé/non soumis ; absence de certificat EV utilisable constatée à ce moment. |
| 18/11/2026 | VALIDÉ | Le propriétaire accepte de ne pas utiliser son propre pilote ; rechercher un pilote open source déjà signé. |
| 18/11/2026 | ORIENTATION | TAP-Windows6 L2 et Wintun L3 ; conserver KVD2 en archive. Compatibilité, licence et VLAN trunk à qualifier ; ne pas figer les versions sans vérifier les distributions. |
| 25–26/11/2026 | VALIDÉ | SoftEther VPN Server Manager comme référence de simplicité et de fonctionnalités ; interface Web principale. |
| 26/11/2026 | VALIDÉ | Password local doit fonctionner sans certificat client ni empreinte obligatoire ; certificat client selon Auth Type ou stratégie choisie. |
| 26/11/2026 | VALIDÉ | Les détails cryptographiques ne doivent pas être à la charge de l'administrateur lors des opérations courantes. |
| 27/11/2026 | VALIDÉ | Kermaria prend en charge la publication, les points de contrôle, l’application et le renouvellement. L’administrateur configure les fonctions et confirme leurs effets dans les écrans métier. La vérification des signatures, la révocation et la protection contre le rollback restent requises. |
| 27/11/2026 | VALIDÉ | Référentiel permanent dans le projet privé. Le propriétaire décide des choix structurants. Son ChatGPT est le référent fonctionnel et architectural. Codex développe, intègre et tient les preuves à jour. |
| 27/11/2026 | VALIDÉ | Utiliser un autre moteur que RRAS pour les accès distants IKEv2 et L2TP/IPsec. Leur activation reste pilotée depuis **Protocoles VPN** dans la console Kermaria. |
| 27/11/2026 | PROPOSITION | Qualifier strongSwan et Accel-PPP sur une passerelle Linux dédiée. L’hôte, les réseaux, le rattachement au courtier et le fournisseur WireGuard sans dépendance RRAS restent à décider avant bascule. Voir la [proposition d’intégration](NATIVE_GATEWAY_REPLACEMENT.md). |
| 27/11/2026 | VALIDÉ | La cible finale se limite à SRV-24 et SRV-25. Les VM Kermaria-IPsec servent à la recette temporaire. L’accès de gestion autorisé depuis SRV-25 vers A se limite à TCP 22. Aucune ouverture Internet. |
| 29/11/2026 | VALIDÉ | Basculer vers le fournisseur définitif sur SRV-24 et SRV-25. La console doit activer IKEv2 et L2TP/IPsec et permettre de vraies connexions Windows. L’exploitation doit être indépendante de A et de RRAS, sans publication Internet des nouveaux accès. |
| 29/11/2026 | PROPOSITION | Évaluer un moteur Linux hébergé à l’intérieur de chacun des deux serveurs Windows. Cette option requiert un arbitrage sur la virtualisation imbriquée et une qualification avant toute installation sur les serveurs. [Conditions de la cible définitive](NATIVE_GATEWAY_REPLACEMENT.md) |
| 29/11/2026 | VALIDÉ | Tous les moteurs définitifs s’exécutent directement sous Windows sur SRV-24 et SRV-25. L’option d’un invité Linux imbriqué est écartée. IKEv2 et L2TP/IPsec sont pilotés depuis la console, avec recette de vrais clients Windows sur le réseau interne, sans RRAS ni ouverture Internet. |
| 30/11/2026 | VALIDÉ | Le site-à-site et l’accès distant IPsec doivent relever du démon géré par Kermaria, avec partage des écoutes UDP 500/4500. Le propriétaire autorise le retrait de l’ancien site-à-site installé à part sur SRV‑25, y compris le profil local et ses secrets. |
| 30/11/2026 | VALIDÉ | Une désinstallation complète du MSI Server doit retirer les ressources appartenant au serveur Kermaria afin de permettre une réinstallation vierge. Une mise à niveau conserve les données du serveur. |
| 02/12/2026 | VALIDÉ | Priorité au SSL-VPN TLS 1.3/TCP de bout en bout sous Windows et au client Windows simple, avancé et administré. Les travaux IKEv2, L2TP/IPsec, WireGuard, OpenVPN, SSTP et les fonctions commerciales secondaires sont suspendus jusqu’au bilan SSL-VPN. Préserver les services en production et conduire la recette sur des Windows isolés. |
| 02/12/2026 | VALIDÉ | Une transaction de droits en attente peut traverser la maintenance MSI si la continuité avec l’état existant est démontrée. Conserver les octets du reçu original, les politiques et les protections de révision. Refuser les formes de transaction dont la reprise ne peut être démontrée. Qualifier une installation vierge sur un invité distinct. |

## Décisions à lire ensemble

- **Transport et identité.** La réorientation du 14 novembre a retenu TLS 1.3/TCP et décrivait alors mTLS. Le 16 novembre, le propriétaire a précisé que le client choisit L2 ou L3 et que l’authentification AD peut utiliser les identifiants sans certificat client obligatoire. Le 26 novembre, il a précisé le même principe pour Password local. TLS avec validation du serveur reste obligatoire. Le port d’écoute reste configurable pour la coexistence avec SSTP.
- **Premier déploiement et neutralité.** Le mandat V1 du 24 novembre retient l’option A, achever et qualifier le périmètre initial avant production. HOME.BZH fournit la cible de recette. L’installation vierge du produit générique demeure vide d’objets métier et indépendante de cette infrastructure. Les jalons du plan de conformité sont des jalons techniques.
- **Publication et confiance.** L’objectif UX est l’application des droits depuis les opérations métier. Les garanties de confiance et de révocation demeurent applicables. Un changement de l’indépendance de la garde, des conditions de reprise ou de la topologie HA nécessite un arbitrage explicite.

Pour chaque nouvel arbitrage, ajouter date, statut, décision, raison, impact et preuves si disponibles. Une décision supersédée doit être explicitement signalée, pas effacée silencieusement.
