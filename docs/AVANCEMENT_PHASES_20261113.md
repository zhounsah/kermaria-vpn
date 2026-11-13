# Kermaria VPN — état réel des phases

**Mise à jour : 13 novembre 2026 (Europe/Paris).** Périmètre : développement et bancs LAB_ONLY. Une compilation, un commit ou un merge ne prouve pas la disponibilité en production.

| Phase | Objectif | Situation vérifiée | Limite ouverte |
|---|---|---|---|
| **1–9** | Socle L2/L3, QUIC, politique, Web | **Socle acquis en LAB** | Pas de produit Windows qualifié |
| **10C** | Contrôle noyau, IRP/IOCTL | **PASS ciblé** : sources et tests | Recette système exhaustive manquante |
| **10D** | Agent/NDIS/QUIC, Ethernet | **PASS LAB natif** : trames L2 et trafic IP | Sécurité, résilience et distribution à étendre |
| **10E** | WDK, catalogue, signature | **PARTIAL** : build et signature LAB qualifiés | Signature officielle Microsoft absente |
| **10F** | Véritable adaptateur NDIS Windows | **PASS LAB** : miniport 0.8.1.2 chargé, Driver Verifier actif | Pilote Windows distribué non qualifié |
| **10G** | Deux Windows en L2 et reprise | **PASS scénario natif** : 3/3 cycles PnP, 15/15 pings, 6 TCP bidirectionnels, nouvelles sessions, PID inchangé | Tests négatifs et corrélation KVR1 pair |
| **11.1** | Enrôlement et administration Web | **PARTIAL avancé** : Control API, WSS, Web ; demande L3 exportée depuis le véritable WPF, validée côté Web | La demande non signée n'accorde aucun droit ; rev5 seulement brouillon |
| **11.2** | L3, routes, DNS, multi-cartes | **PARTIAL** : deuxième adaptateur Windows Wintun L3 créé depuis la console (configuration machine rev4 appliquée) | Trafic de cette carte, routes/DNS Windows et autorisation complète non prouvés |
| **12.1** | Protocoles multiples | **PARTIAL** : catalogue global, tous les hubs partagent les moteurs disponibles, UN protocole choisi par le client pour chaque connexion ; tests isolés | Interopérabilité complète des protocoles non validée dans le produit |
| **12.2** | Always On | **PARTIAL** : contrats et prototypes | Bascule automatique de bout en bout non qualifiée |
| **12.3** | HA | **Prototype LAB** : tests de fencing isolés | Failover SRV-24/25 non prouvé en production |
| **12.4** | IKEv2/IPsec, L2TP/IPsec | **PARTIAL** : travaux et essais isolés | Interopérabilité produit et administration unifiée non prouvées |
| **Distribution** | MSI, signature, mise à jour, exploitation | **NON PRÊT** : prototypes/paquets LAB | Pilote Microsoft signé, MSI RC1 complet, installation vierge, reprise/rollback et exploitation |

## Faits vérifiés le 13 novembre

**Pilote KVD2 0.8.1.2.** Les trois cycles PnP natifs sur Windows A sous Driver Verifier ont passé avec reconnexion en 1,46–1,54 seconde, sans redémarrer le service. La première campagne mesurait 62,18 puis 60,35 Mbit/s en descendant sur 60 secondes. L'essai A/B/A ultérieur sur le même pilote, serveur et session montre **60,75 / 91,85 / 62,44 Mbit/s** avec l'option iperf3 -w 65536 / sans -w / avec -w. Le problème de débit de 35 % **n'est pas imputable au pilote sans autre preuve** : les paramètres historiques ne sont pas strictement identiques. La différence entre les versions 0.8.1.1 et 0.8.1.2 reste à mesurer à options égales. Sources : [reprise PnP](RC1_PNP_MULTICYCLE_RESULTATS_20261113.md), [A/B/A iperf](RC1_KVD2_SOCKBUF_AB_20261113.md), [diagnostic Codex](DIAGNOSTIC_PERFORMANCES_KVD2_RC1_20261113.md).

**WPF/Web/L3.** Deuxième Wintun L3 présent, créé par configuration centrale appliquée rev4, mais pas de preuve de trafic sur cette carte. Export réel d'une demande depuis WPF, import vérifié dans le validateur Web et préparation d'une rev5 non publiée. Source : [recette WPF](RC1_WPF_NATIVE_VALIDATION_20261113.md) et [intégration RC1](RC1_INTEGRATION_20261113.md).

**Rust/mTLS Speed8.** Une campagne historique a prouvé un trafic QUIC/mTLS bidirectionnel avec politique signée et révocation effective. Sur le banc actuel, **la politique rev2 est expirée et révoque le client**. Les essais de réautorisation rev3 ont été validés sur des COPIES du journal ; l'émission sur le journal réel a été refusée par le contrôle de sécurité. Aucune reconnexion actuelle ne peut être annoncée. Ne pas contourner cette limite ni effacer l'historique anti-rollback. Relire certificats et CRL/CDP avant reprise. Source : [preuve Rust initiale](RC1_RUST_SPEED8_RESULTATS_20261113.md), branche feat/rc1-signed-recovery-20261113.

## Prochaines étapes prioritaires

### Intégration locale Sol/Terra du 13 novembre

Les trois missions ont été lancées avec les paramètres explicites
`gpt-6.1-terra` / `high`, acceptés par l'outil multi-agent. Les correctifs relus
couvrent l'import Web concurrent (11.1), la conservation du journal de rollback
face à un état backend inconnu (11.2), le protocole figé par intention et la
liaison exacte des observations natives (12.1/12.4), le nettoyage à l'arrêt
Always On (12.2), et le fencing d'une reprise sous le même nom de nœud (12.3).
Les 13 commandes locales ont réussi : 66 tests Web, 112 assertions
multiprotocoles, matrice des 16 choix, suite Always On et 14 régressions,
suite réseau sur doubles, 96 contrôles RAS, 79 contrôles RRAS et 20 tests HA.
Les deux builds .NET contrôlés passent sans avertissement ; le build Web passe.
Voir le [rapport](RAPPORT_PHASES_11_12_SOL_TERRA_20261113.md) et les
[sorties brutes](../lab/evidence/s11-s12-sol-terra-20261113/validation.json).
Les états PARTIAL/Prototype ci-dessus sont conservés : aucun nouvel essai natif,
aucune politique Rust émise, aucun déploiement ni travail de phase 10.

### Priorités de la mission active

Le point 3 historique ci-dessous concerne la phase 10 et reste **suspendu**.
Pour ce lot, la prochaine action décisive est une qualification native bornée
sur une VM KVP exactement identifiée et restaurable, avec identité/politique
obtenues par une voie autorisée distincte du signataire rev3 refusé.

1. **P0 :** contrôler CRL/CDP et ouvrir un circuit autorisé de réautorisation Rust sans contourner le refus antérieur.
2. **P0 :** qualifier dans un même essai les binaires Windows, WPF/Web, politique signée, session QUIC/mTLS et trafic natif.
3. **P0 :** terminer KVR1/Verifier et les tests négatifs NDIS ; comparer les pilotes avec la même configuration iperf3.
4. **P1 :** qualifier routes/DNS, multi-adaptateurs, Always On, HA et interopérabilité standard.
5. **P1 :** certifier le pilote et qualifier MSI, installation vierge et rollback.

## Politique de fusion

La convergence de la RC1 a une couverture de compilation et de contrats ; elle n'est **pas** une release qualifiée. Les rapports de recette peuvent rejoindre la branche principale, sans promouvoir automatiquement le code du pilote KVD2 ni le signataire rev3 actuellement bloqué. Le mode Web de démonstration est accessible uniquement via ui_mock=LAB_ONLY, utilise des données fictives et ne constitue aucune preuve de fonctionnement VPN.

## Prévol de clôture native 11/12 — 13 novembre 2026

Le [rapport de clôture conditionnelle](CLOTURE_PHASES_11_12_20261113.md) documente le contrôle de la topologie KVP-SPEED8 en lecture seule : les trois identités Hyper-V correspondent, le commutateur est Private, mais le serveur Speed8 est Off et aucun checkpoint n'est présent sur les trois VM. Le résultat machine est [NO_GO](../lab/evidence/s11-s12-native-readiness-20261113/hyperv-prerequisites.json). Les certificats/CRL, la politique signée en cours et les tests de restauration restent non vérifiés.

Un correctif de robustesse 12.2 borne l'attente de nettoyage à l'arrêt même lorsque le backend ignore le jeton d'annulation. Test Always On non coopératif PASS ; aucune mise en réseau ni connexion VPN native n'est revendiquée. La phase 10 reste suspendue.
