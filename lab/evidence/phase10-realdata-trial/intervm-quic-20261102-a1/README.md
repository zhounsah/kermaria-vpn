# Recette QUIC synthétique inter-VM — `p10-synth-20261102-a1`

## Résultat constaté le 2 novembre 2026

Les trois VM isolées ont exécuté le serveur Rust Windows et deux clients .NET Windows sur leurs interfaces de contrôle privées. Le serveur a écouté **uniquement** sur `198.18.10.1:4433` et `198.18.20.1:4433` en UDP ; l'hôte CRL sur les mêmes IP au port TCP `18080`. Les sockets ont été relevés dans l'invité. Le contrôle réseau `scripts/Phase10-Test-ControlPlane.ps1` a rendu code 0 avec `HOST_PRIVATE_TOPOLOGY_PASS` et `CONTROL_PLANE_OK`. Les essais directs A→`198.18.20.2` et B→`198.18.10.2` ont échoué ; les clients n'avaient ni route directe ni route par défaut et le forwarding serveur était désactivé.

Le run Ethernet synthétique commun `ABABA9A6543446352E702DA41CD27C5C` a produit :

| VM | Admission KVP3 | Écritures locales | Trames du pair identiques reçues | Autres trames | Journal |
|---|---|---:|---:|---:|---|
| A `KVP-P10-NDIS-TEST-01` | `198.18.10.2:45001` → `198.18.10.1:4433`, port 1, VLAN 10, révision 1 | 120 | **118** | 0 | `a-client-A-2.stdout.log` |
| B `KVP-P10-CLIENT-B` | `198.18.20.2:45002` → `198.18.20.1:4433`, port 2, VLAN 10, révision 1 | 119 | **117** | 0 | `b-client-B-2.stdout.log` |

Les deux journaux stderr correspondants sont vides. Le client n'imprime `OK` qu'après réception d'au moins une trame octet par octet conforme au run et à la MAC du pair. Le serveur a journalisé deux `session_open` pour `lab-org/lab`, ports 1 et 2, puis deux `session_closed` et les purges FDB. Les processus clients avaient quitté leur exécution lors de la collecte ; leurs codes de sortie système n'avaient pas été capturés pour ce run. Les `OK` et compteurs de réception sont des preuves applicatives, non une capture NDIS. Les journaux serveur ne contiennent pas d'identifiant de session commun au run ; la corrélation repose sur le run partagé A/B, les ports et l'ordre des événements.

Une tentative A avec MAC attendue modifiée a rendu **code 1** et `Liaison KVP3 différente des valeurs attendues.` Le serveur a ouvert puis fermé cette session, sans entrée FDB. Ce résultat établit le refus de liaison **côté client avant émission** ; il ne valide pas un refus d'usurpation MAC par le serveur. Les refus d'identité, MAC source forgée et ACL dans cette topologie inter-VM restent à produire séparément. Les anciens bancs locaux du serveur ne remplacent pas ces preuves.

Les premiers lancements A/B avaient échoué avec `PlatformNotSupportedException : QUIC indisponible` : l'EXE .NET 10 autonome ne contenait pas `msquic.dll` chargeable. La DLL Microsoft signée, 537 400 octets, SHA-256 `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61`, a été vérifiée puis déposée à côté de chaque EXE. La publication est corrigée par `1423fff`; le binaire corrigé n'a pas été redéployé, puisque les invités ont réussi avec l'EXE précédent et la DLL app locale.

Dans le worktree intégré à `1423fff`, `test-quic-publish.ps1` a rendu code 0 : publication `win-x64` avec `msquic.dll`, `--check-quic` vrai, autotest vrai, puis `--check-quic` faux avec code 2 pour une copie volontairement dépourvue de DLL. Le nouvel EXE publié localement a SHA-256 `5803964084D554A91F0EFD96B1497D861DA762D2619B453C30E7696B3C0843E7`. Il n'a pas été testé dans A/B ; leurs preuves concernent le binaire précédent et la même DLL app locale.

## Matériel et empreintes

Le transfert direct RDC-07 → PowerShell Direct des trois VM a suivi l'autorisation explicite de l'utilisateur, avec UUID Hyper-V, vSwitch Private, rôle, manifeste et SHA-256 contrôlés. Aucun fichier n'a été déposé sur l'hyperviseur et aucun chemin refusé antérieurement n'a été réutilisé sans cette autorisation. Le manifeste privé hors Git `manual-handoff-manifest.json` a SHA-256 `62FE210EF1BBA04C7B9E375C9CEBD2AA9AD91406FC60AE8FFCC106AB8B48FE2B`. Les dossiers `config` invités étaient protégés par DACL non héritée, SYSTEM et Administrateurs seulement.

| Élément | Invité | SHA-256 vérifié |
|---|---|---|
| Serveur Rust `kvp-server-lab.exe`, 8 864 749 octets | Serveur | `62366D0B3FDBE11FEF8E0EA847278F2173978A5F04553A469087749211E7AEB9` |
| Hôte CRL `kvp-crl-host-lab.exe`, 4 293 605 octets | Serveur | `112243F135C361D9B9605920262FBD0E73515FC8BD7BDE32DC0068F1B95DF312` |
| Client `Phase10Client.exe`, 73 660 137 octets | A et B | `9400CB58D58733A115F48FA52293186DDF413F9BBEE305A8ACBFB486D72C0398` |
| CA `ca.der` | A, B, serveur | `581CB957C82748802D4E484928C1E609F6841B94D4B28D578346DDD48CC9B16E` |
| CRL 511 octets, récupérée via HTTP depuis chaque client | A et B | `028D237BAB5C100548C18621A049FCF55C7931A9A65960085D6549D6F1D1E255` |
| PFX A/B distincts | A / B | `61BA137B09814865FDDE4F0F4DD7D276750E8ADD6AABD6D3BBB63F299CF43C93` / `4363E29E279410559983CE82397D975A9DD977F6B4B71EC3D13CBF428E375A3E` |

La CA avait pour thumbprint `293B042D438AB515B2ABE3DD392FFE63E459EF61`. Le certificat client A était `16ABF95749028757888E341DE32C7228B45EFE21`, B `84B9C148D1048605273C2A6B78B216D29A62139B`, chacun dans `LocalMachine/My` avec clé privée. Les deux certificats et la CA ont été retirés après la campagne. La politique Ed25519 révision 1 expirait le **2026-11-02 23:08:06 UTC** ; toute reproduction doit créer une nouvelle campagne complète.

`guest-logs-sha256.json` donne taille et hash SHA-256 invités de chaque journal copié octet par octet dans ce dossier. Le journal anti-rejeu `server-policy-journal.txt` a 273 octets et SHA-256 `08D7DDE50FFE761B0C6F17885B13B4481C454B056AF4CD94FDEF98B5A5DA52D5`. Aucun contenu de clé ou de mot de passe n'a été archivé.

## Retour arrière exécuté

Le serveur PID 3540 et l'hôte CRL PID 6132 ont été arrêtés après vérification de leur chemin et du SHA-256 des EXE. Les quatre sockets liés aux deux IP/ports étaient fermés. Les quatre règles de pare-feu nommées `KVP-P10-{A,B}-{CRL,QUIC}-p10-synth-20261102-a1` ont été retirées. Les deux clients et le serveur ont perdu tous les fichiers de campagne par nom et hash exact ; les quatre certificats importés dans A/B ont été retirés après vérification de leur DER. Les dossiers `run-p10-synth-20261102-a1` contenant les logs restent dans chaque invité. Voir `scripts/Phase10-Stop-Synth-LAB.ps1` et `scripts/Phase10-Cleanup-Synth-LAB.ps1`.

Un contrôle indépendant après nettoyage a trouvé A et B avec dossiers racine/config vides, respectivement six et quatre journaux conservés, sans CA ni certificat client de campagne. Le serveur a gardé uniquement son ancien `kvp-server-lab-1ef6260.exe` préexistant à la racine, aucun fichier config, quatre journaux et aucun certificat de campagne. Cet ancien EXE n'a pas participé à la recette.

## Limite du jalon

Ces trames ont été construites par le programme de recette, **pas par la pile réseau Windows ni par les miniports NDIS**. Le build DATA_TRIAL prouvé est celui de `24a9b7e` et ne couvre pas les sources plus récentes. Aucun pilote DATA_TRIAL n'a été signé, installé ou chargé ; aucun `Connected`, ARP ou ICMP via VPN n'est établi. Le constat NDIS indépendant est dans `../ndis-review-02.md`.
