# Grants signés de sélection provider — LAB_ONLY

Le document v2 accepte aussi `openvpn_tunnels`, permission distincte du seul
sous-réseau connecté du banc Windows. Ce champ est facultatif et n'est pas
reconduit par la sérialisation de `Policy` seule ni par `propose_enrollment`.
Il lie deux certificats/bindings/ACL, hashes image/config, nonce et bail bref ;
`authorize_openvpn_tunnel` exige le journal courant et les deux identités non
révoquées. Il ne prouve aucune session mTLS du moteur, réservation OS globale
ou connexion produit. [Implémentation, tests natifs et limites](../kvp-openvpn/PRODUCT_AUTHORITY.md).

La politique v2 signée peut contenir `provider_grants`, tableau facultatif. Une politique historique sans ce champ reste valide et n'autorise aucun provider. Chaque entrée exige tous les champs suivants : `organization_id`, `certificate_sha256` (SHA-256 minuscule du certificat DER), `hub_id`, `port_id`, `provider_id`, `protocol` (`quic`, `wireguard`, `openvpn`, `ikev2` ou `sstp`), `layer` (`l3` ou `l2`), `routes`, `dns`, `policy_revision` et `policy_expires_at`. Les listes utilisent exactement les mêmes objets que `router.client_networks`. Il n'existe aucun provider, protocole, route ou DNS par défaut.

La vérification de signature, la structure v2, les bindings, ACL, le routeur et les grants L3 client sont vérifiés avant le commit anti-rejeu. Chaque grant provider doit correspondre au même certificat et au même hub/port et contenir des routes et DNS exacts déjà autorisés par ce grant L3. Chaque serveur DNS doit aussi appartenir à une route sélectionnée. Un même tuple hub/port/certificat/provider ne peut apparaître deux fois, même avec des protocoles différents. SSTP est autorisé en L3 seulement ; L2 est réservé à QUIC ; un grant L2 exige lui aussi un grant L3 client valide. Ces règles ne constituent pas une preuve d'implémentation d'un datapath L2 ou L3.

`VerifiedPolicy::authorize_provider` exige le certificat DER réel, l'organisation, le hub, le port et la sélection complète, y compris listes de routes et DNS dans leur ordre signé. Il vérifie la période, la révocation et le contenu courant du journal ; une politique précédemment vérifiée est refusée après changement de révision. Le moteur doit fournir une horloge, un journal et une identité de certificat fiables et réitérer l'autorisation avant chaque opération sensible. Le journal local existant ne prouve pas l'absence de restauration d'un snapshot complet : un ancrage indépendant reste nécessaire. Ce helper ne crée ni session ni état Candidate/Connected et ne prouve ni possession de clé privée ni révocation externe en temps réel.

La représentation publique historique `Policy` ne transporte pas ces nouveaux grants : ils sont conservés par `VerifiedPolicy`, accessibles en lecture seule via `provider_grants()`, et autorisés exclusivement via le helper. Une proposition issue de `propose_enrollment` doit donc être explicitement enrichie et signée à nouveau pour réémettre les grants avec sa nouvelle révision et expiration. La sérialisation de `Policy` seule ne les reconduit pas.

## Liaison de clé publique WireGuard

Un grant `wireguard` peut inclure `wireguard_public_key` : exactement 32 octets non nuls en Base64 standard canonique avec padding. La clé est couverte par les mêmes octets signés que l'organisation, le certificat DER (empreinte SHA-256), le hub, le port, le provider, les routes, les DNS et la révision/expiration. Une clé invalide, un champ explicitement nul, un doublon de clé dans une même politique ou une clé sur un autre protocole rendent le document invalide avant commit. Les anciens grants WireGuard sans ce champ restent lisibles mais ne sont pas autorisables. `authorize_provider` refuse désormais tout protocole WireGuard : l'appelant doit employer `verify_wireguard_provider_binding`, qui ne fournit qu'un constat de binding, pas une admission.

L'unicité entre organisations ne peut pas être établie par un document signé propre à une seule organisation. Le helper exige donc un `WireGuardKeyRegistry` externe, global, exclusif et sérialisé avec les changements de politique et révocations, couvrant aussi le hash de la politique courante. Aucune implémentation réelle de ce registre n'est fournie ; en son absence ou en cas d'erreur le contrôle refuse. Le registre de test est un double et ne prouve pas l'unicité en déploiement. Le journal local ne protège pas contre un rollback complet sans ancrage indépendant.
