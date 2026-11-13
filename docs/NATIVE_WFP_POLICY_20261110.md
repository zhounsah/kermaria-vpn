# Backend Windows WFP natif — 10 novembre 2026

Le projet `windows/server/Kermaria.NativeGateway.Policy` implémente les appels réels `fwpuclnt.dll` : sessions, transactions, provider/sublayer persistants, création de filtres, lecture par clé/identifiant et suppression. Build Release x64 sans avertissement. **Recette native ciblée PASS sur la VM KVP-WIN-GW de SRV-01, coordonnée avec Carson : trafic autorisé/interdit, crash du détenteur, permissions disparues et baseline persistante conservée, puis purge exacte. Aucune qualification de production.**

## API

- `WindowsWfpBackend.CreateBaseline(plan, providerGuid, sublayerGuid, authorization)` : exige des GUID dédiés non nuls, refuse tout objet existant, crée provider/sublayer et refus persistants dans une transaction. Chaque filtre est relu par son ID et comparé avant commit. `Dispose` ferme les sessions et laisse la baseline persistante.
- `Bootstrap(binding, nativeGateway, 5093, bootstrapAuthorization, lifetime, cancellationToken)` : phase avant grant de données, exclusivement TCP 5093 vers une passerelle /32 explicitement déclarée dans le pool du client, LUID et préstage mTLS/Kerberos attestés au caller. Durée maximale une minute, aucune permission LAN ni ICMP. `IServerBootstrapAuthorization` distingue cette phase de la confirmation tunnel.
- `Permit(binding, allowedPrefixes, controlAddress, controlPort, authorization, lifetime, cancellationToken)` : exige un `NativePeerBinding` (/32, LUID, empreinte SHA-256 du certificat principal), une `IServerPeerAuthorization` et une durée maximale de cinq minutes. `CheckBinding` doit vérifier au caller mTLS, les droits du hub et la liaison effective au backend crypto/session. Le /32 ne prouve aucune identité. La méthode construit les règles depuis le plan et les installe dans une session WFP dynamique distincte ; expiration monotone, annulation et révocation ferment cette session. Vérification de l'autorisation toutes les 100 ms. La propriété `Failure` du permis distingue la révocation/erreur de l'expiration normale.
- `ReadStatus` / `Inspect(receipt)` / `InspectFilters(receipts)` : lectures natives transactionnelles, présence et conformité des objets. Le contrôle porte sur les clés, FilterID, contenu logique, poids/type, marqueurs et DACL privées SYSTEM/Administrateurs. Les reçus sont copiés avant utilisation pour éviter une mutation concurrente pendant la purge.
- `PurgeBaseline(receipt, authorization)` : vérification complète puis suppression des seules ressources du reçu dans la même transaction ; toute collision, modification ou référence inconnue provoque l'abort. Les permits doivent d'abord être fermés. Aucun Delete aveugle.

Le caller doit conserver le reçu dans un emplacement protégé et auditer sa provenance. Les FilterID sont des identifiants d'exécution : un changement après redémarrage BFE entraîne un refus, jamais une adoption implicite. Un crash entre le commit et la sauvegarde du reçu peut laisser une baseline orpheline bloquante ; son nettoyage exige une reprise explicite et ne doit jamais être improvisé à partir du seul nom.

## Règles et interfaces

Les pools IPv4 privés, exclusions historiques et passerelles natives /32 sont fournis explicitement ; aucune plage active par défaut. Le plan parent peut fournir les deux sous-blocs RAS/WG disjoints en conservant le /30 historique. Aucune modification NAT n'est réalisée ici. Les sous-blocs RAS/WG d'un hub peuvent être disjoints. Les destinations générales autorisées ne peuvent recouvrir aucun pool ni réseau historique exclu. Le serveur de contrôle /32 doit être explicitement déclaré comme passerelle native s'il est situé dans le même pool, avec exception TCP limitée au port configuré et ICMP limité aux types 0/8 ; le caller doit attester cet endpoint. Un filtre TCP ne vérifie pas mTLS lui-même.

Baseline : refus source et destination des pools à IPFORWARD_V4, refus remote à INBOUND_TRANSPORT_V4. Permits : source client et destination autorisée à l'aller, source autorisée et destination client au retour, accès local remote/client et local/destination. Chaque permis est lié à l'interface : source-index obtenu depuis le LUID (aller IPFORWARD), IP_FORWARD_INTERFACE/LUID (retour), IP_LOCAL_INTERFACE/LUID (inbound transport). La conversion index↔LUID est vérifiée lors de l'ajout. La possession de la session, l'anti-usurpation du pair et leur maintien restent obligatoires au caller.

Les filtres partagent une sublayer dédiée de poids 65535 ; les permits ont un poids UINT64 supérieur aux deny dans cette sublayer. Permits soft, deny hard par défaut. Aucun profil global du pare-feu, aucune règle physique et aucun pilote ne sont modifiés. Les conflits avec d'autres sublayers doivent être qualifiés par trafic sur la cible ; une lecture seule ne prouve pas le résultat d'arbitrage.

## Vérifications et recette

`dotnet run --project windows/server/Kermaria.NativeGateway.Policy.Tests/Kermaria.NativeGateway.Policy.Tests.csproj -c Release` : plans/refus, contrats LUID/principal, transactions simulées, fermeture sur expiration et révocation, refus du backend avant ouverture WFP. Taille/offset managés x64 contrôlés : filtre 200 octets, union contexte offset 152. Aucun compilateur SDK C présent ; aucune preuve C revendiquée.

Runner autonome publié par `dotnet publish ... -c Release -r win-x64 --self-contained true`. Modes explicites `--wfp-guest`, `--wfp-inspect`, `--wfp-purge`, uniquement SYSTEM sur KVP-WIN-GW et répertoire `C:\LAB_ONLY\wfp-policy-*` sans reparse, ACL privée. Son autorisation est une **fixture LAB**, sans preuve Kerberos/mTLS produit. La recette native a exercé : Add/Get/roundtrip, collision refusée, abort réel après un ajout, trafic initialement refusé puis permis/interdit simultanément, kill du détenteur, lecture des permits absents et baseline intacte, purge exacte. Il ne s'agit pas d'une nouvelle campagne de débit.

Audit structuré ETW `Kermaria-NativeGateway-Policy` : opérations, GUID et identifiants natifs, codes d'erreur, sans secret. Le runner collecte ces métadonnées sur stdout.

Persistance ne signifie pas filtrage avant démarrage BFE : aucun filtre BOOTTIME. Le redémarrage BFE/OS n'est pas qualifié ; les listeners natifs doivent rester fermés tant que la baseline n'est pas vérifiée effective.

Références primaires : [FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0), [gestion et durée de vie](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management), [conditions par couche](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer), [arbitrage](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration), [lecture de sécurité](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetsecurityinfobykey0), [SDK fwpmu.h Microsoft](https://raw.githubusercontent.com/microsoft/win32metadata/main/generation/WinSDK/RecompiledIdlHeaders/um/fwpmu.h).

## Résultat natif observé

Le 10 novembre 2026, 21:12–21:13 Paris, Windows Server 2025 x64, carte WG réellement créée et détenue par le backend de Carson. LUID `14918723521478656`, nouvelle carte GUID `1659d157-4500-4a35-83fb-513e81bc55e3` : Windows a réutilisé le LUID après recréation, donc le LUID seul ne démontre jamais la continuité ni la propriété de la carte.

| État | Pair autorisé .1 | Cible exclue .3 | État WFP lu |
|---|---:|---:|---|
| Avant WFP, contrôle Carson | 3/3 | 3/3 | aucun objet de ce lot |
| Permits dynamiques actifs | 2/2 | 0/2 | 6 permits conformes |
| Après kill du processus 5648 à 21:12:35 | 0/2 | 0/2 | 6 permits absents, provider/sublayer et 3 deny intacts |
| Après purge exacte | 2/2 | 2/2 | provider/sublayer et 3 deny absents |

Le défaut initial de roundtrip était l'ajout automatique de `FWPM_FILTER_FLAG_INDEXED=0x40` par BFE sur les permits. Le SDK Microsoft confirme ce flag d'indexation. La comparaison normalise **ce seul flag**, conservant les autres contrôles. Une tentative avec une carte expirée a ensuite été refusée par `ConvertInterfaceLuidToIndex` (code 2), sans commit du permis. Les receipts précédents ont été purgés et leur absence relue avant reprise contrôlée du même critère. Collision native refusée et abort réel après un ajout : provider et sublayer de l'opération avortée absents.

Synthèse vérifiée et journaux : `windows/server/Kermaria.NativeGateway.Policy.Tests/evidence-20261110/summary.json` et fichiers `final-*.jsonl`. Empreintes des deux DLL identiques entre publication locale et invité. DLL policy exécutée : SHA-256 `02EAE968B32588DE4D18248100D5149CCB68C511B6D700A0E05D14CC5829FD9E`.

Limites exactes : trafic ICMP **INBOUND_TRANSPORT** observé ; règles IPFORWARD aller/retour réellement ajoutées et relues, mais pas de trafic LAN transféré dans ce scénario à deux invités. Authentification du runner = fixture LAB, pas preuve Kerberos/mTLS produit. Bootstrap TCP5093 et passerelles dans pool testés localement ; HTTPS mTLS bootstrap réel reste au caller. Aucun BFE/reboot OS, IPv6 ou déploiement de production testé. RRAS doit être provisionné IPv4-only pour les nouvelles sessions et WireGuard restreint aux AllowedIPs IPv4 au backend ; aucune désactivation IPv6 globale n'est faite par ce projet.

Le caller doit surveiller l'état effectif et arrêter les transports si la baseline devient absente/non conforme. Le contrôle d'expiration est exécuté en user-mode : aucune garantie contre la suspension d'un processus vivant n'est revendiquée. Ne pas assimiler le test crash réussi à un test de suspension ou de redémarrage BFE.


## Exemple d'intégration (sans configuration active par défaut)

1. Construire `NativePolicyPlan` avec les sous-blocs et passerelles issus de `NativeHubAddressPlan`, plus l'exclusion historique /30.
2. Créer/relire la baseline avant les transports et sauvegarder le reçu sous ACL machine privée.
3. Après préstage physique mTLS/Kerberos et création native vérifiée, appeler `Bootstrap` avec le LUID réel et `IServerBootstrapAuthorization` : seule la passerelle native TCP5093 passe.
4. Vérifier au caller le principal mTLS réellement observé par le listener sur l'IP tunnel, la source et l'identité de session/peer crypto ; ensuite appeler `Permit` avec les AllowedPrefixes effectifs du hub et une nouvelle autorisation de grant. Fermer le bootstrap.
5. Sur complétion/erreur de lease, expulsion, changement d'identité/interface ou défaut d'état effectif, fermer le transport et ne pas reprendre implicitement. Conserver la baseline jusqu'au retrait explicite autorisé.

La recette démontre le mécanisme de filtrage et de crash ; les étapes d'identité réelle ci-dessus sont fournies par le lot parent, pas par les fixtures de tests.
