# Reprise WPF native — 4 novembre 2026, LAB_ONLY

La [synthèse et les limites](../../../docs/MVP_PILOTABLE_LAB_20261104.md) font foi. Cette reprise ne modifie aucun pilote, VM de production, vSwitch ou réseau HOME.BZH. QUAL, C2 et le relais utilisent des VM jetables et deux segments Hyper-V `Private` distincts.

## Captures et états

| Étape | Capture console C2 | Témoin natif |
| --- | --- | --- |
| `Connecter` WPF, `Connecté` | [WPF connecté](wpf-C2-connected-native.jpg) | [Service, miniport Up, relais](wpf-C2-connected-native.json) |
| `Déconnecter` WPF, `Déconnecté` | [WPF déconnecté](wpf-C2-disconnected-native.jpg) | [Service, miniport Disconnected, relais](wpf-C2-disconnected-native.json) |
| QUAL et C2 simultanément | [WPF C2 connecté](wpf-C2-connected-with-QUAL-native.jpg) | [Deux `status: Connected`](simultaneous-wpf-control-status.json), [isolation](simultaneous-isolation-preflight.json), [3/3 ICMP par sens](simultaneous-wpf-ethernet-pings.json) |
| Fermeture de la seconde session | [WPF C2 déconnecté](wpf-C2-disconnected-after-QUAL-native.jpg) | [QUAL](qual-disconnect-after-wpf.json), [deux SCM et miniports](final-wpf-control-status.json), [relais arrêté](relay-revision2-stop.json) |

La preuve antérieure des huit étapes sur la même trame dans chaque sens est conservée dans [la campagne DATA_TRIAL](../../../docs/PHASE10D_10E_C2_TRANSPORT_NATIVE_20261104.md). Les six pings de cette reprise ont été observés par la pile Windows et les voisins MAC, sans nouvelle capture PktMon par trame.

## Identité, IPC et PKI

L'exécutable WPF C2 SHA-256 `1B30FBF6E9B7BE20736ECF2972CD33563D5F7348B804299B02F0B98EF09102FD` a tourné en session console 1 sous `KvpC2Admin`, PID 3908. [ACL et tâche manuelle](wpf-C2-launch-acl-final.json). La première tentative de lancement a retourné `0x80070005` ; l'ACL du seul paquet WPF C2 a reçu `ReadAndExecute` pour le SID individuel autorisé. La tâche ne possède aucun déclencheur automatique. Le contrôle IPC n'accorde pas de profil au seul SID de groupe `S-1-5-4` ; voir [contrat](../../../docs/CONTRAT_IPC_MVP_PILOTABLE_LAB_20261104.md) et [tests ciblés](ipc-sid-tests-reprise-wpf.txt).

La politique LAB_ONLY [révision 2](policy-revision2-public-proof.json) a été vérifiée et [stagée](policy-revision2-relay-stage.json). Le script de démarrage initial a lancé les processus et règles, puis a échoué sur la lecture du journal anti-rejeu verrouillé par le serveur. Son code a été corrigé pour signaler ce verrou, sans rejouer le démarrage actif ; [lecture indépendante](relay-revision2-active.json), puis [arrêt ciblé](relay-revision2-stop.json) après fermeture 3/3 des sessions. Le journal n'a pas été effacé. Aucune clé privée ou PFX n'est ici.

Tests locaux après le changement de contrat : [commandes, codes et empreintes des journaux](tests-reprise-wpf.json), [suite client](client-tests-reprise-wpf.txt), [contrôle IPC ciblé](ipc-sid-tests-reprise-wpf.txt). Ces tests à doubles ne remplacent pas les états natifs ci-dessus.
