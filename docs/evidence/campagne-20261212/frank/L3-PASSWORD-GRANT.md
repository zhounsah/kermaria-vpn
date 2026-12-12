# Grant de session L3 Password et AD · 12 décembre 2026

Base de campagne `65610a53`. Implémentation de l’option B dans `codex/vpn1212-frank`. Candidats réservés serveur 1.0.73 et client 1.0.25, sous réserve d’intégration et de validation. Les contrôles locaux couvrent le code et ses fixtures. Maxwell possède la recette Windows native.

## Chaîne d’autorisation

1. La publication signée contient un droit `router.subject_networks` pour un sujet L3, un hub et un port exacts. La validation exige le binding Password, la paire privée /30, les ACL et le transit bidirectionnel signés. Les résolveurs privés appartiennent aux destinations autorisées. Les suffixes DNS sont explicites, distincts et sans portée globale.
2. KVP4 authentifie le compte, vérifie le sujet signé et réserve une génération. Le moteur demande le grant au courtier existant par son tube local authentifié. Le grant ECDSA P-256 est lié au sujet, au nonce, à la génération, à la révision, au port, au VLAN et à la paire. Il contient les routes et les règles DNS. La révision active, la génération et le droit sont relus pendant l’envoi de l’admission.
3. Le serveur doit avoir un signataire sélectionné. Le signataire du courtier commercial conserve son périmètre d’organisation et de hub. Le signataire SSL dédié réutilise le même accès au magasin machine lorsqu’aucun courtier natif n’est configuré. Le retrait, l’indisponibilité ou l’ambiguïté du signataire font échouer l’émission. Un autre signataire ne se substitue jamais à celui demandé.
4. L’export vérifie la politique observée par le moteur et incorpore la SPKI du signataire. L’import présente le SHA-256 de la SPKI et exige la saisie de la valeur obtenue auprès de l’administrateur. Le jeton de revue, la configuration, le profil typé et la clé sont liés jusqu’à la publication. Le client valide cette clé avant mutation Wintun et compare chaque coordonnée KVP4 et la durée du grant.
5. Le routeur contrôle les deux sens de transit. Une session ancienne sans grant est bornée à la paire. Le client borne les routes aux destinations signées et préserve le chemin de contrôle TLS. L’application et la restitution des règles DNS par suffixe sont couvertes sur doubles. Le fournisseur CIM refuse toute écriture tant qu’il ne peut pas démontrer une restitution conditionnelle. Le contrôle d’expiration tourne aussi lorsque le tunnel ne transporte aucune trame. Une nouvelle révision ferme les admissions routées V2, même pour une publication qui conserve le fabric et les autres sessions. V1 certificat et la négociation L2 conservent leurs parcours.

## Preuves locales

| Vérification | Observation |
| --- | --- |
| `cargo test --locked --offline -p kvp-policy --test subject_networks` | 2 tests. Portée signée, DNS et refus de préfixes, modes, droits et suffixes incohérents. |
| `cargo test --locked --offline -p kvp-transport-quic --lib directory_wire_scoped_organization_and_legacy` | Négociation sur TLS local avec anciennes admissions et cas où le grant demandé est absent. Le code transport commun à ce test se trouve dans `directory_tls.rs`. |
| `cargo test --locked --offline -p kvp-server --lib` | 90 succès, 1 ignoré à cette exécution. Le test du routeur refuse le transit en dehors du lien ou droit signé. Les scénarios L2 Password, AD, WSS, retrait et maintien du témoin passent. |
| `DirectoryBrokerBudget.Tests --password-network-grant-fixture` | Choix explicite du signataire et refus de repli, signature et vérification de routes et DNS sur une clé éphémère, refus sans consentement, jeton ou droits attendus. |
| `Kermaria.NetworkAccess.Tests` et `L3QualificationTests` | Signature, paire, DNS, révision, sujet, nonce et génération, refus V1/V2 croisés, absence de repli après refus cryptographique et expiration au repos. |
| `Kermaria.Agent.Tests --commercial-profile-import` | 146 contrôles. Compatibilité, revue obligatoire, comparaison et refus d’une empreinte différente, preuve périmée ou consommée. Publication vers stockage machine protégé ignorée dans ce contexte non élevé. |
| `cargo check --locked --offline -p kvp-server --bin kvp-server-production`, compilations .NET Release, TypeScript et Vite | Le moteur, l’API, l’agent et le client WPF compilent. La console Web est construite avec les entrées Node locales de TypeScript et Vite. |
| `dotnet build server/control-api/Kermaria.CommercialHost/CommercialHost.csproj -c Release` | L’hôte de gestion utilisé pour le paquet commercial compile avec les sources explicitement référencées. |

## Scénario natif et voisin physique

Maxwell renouvelle la CRL par la procédure LAB autorisée avant l’essai sur candidates. La cellule retenue utilise un véritable TAP L2 admis au second hub routé, sur les ressources de fixture prévolées. Relever routes Wintun, flux applicatifs dans les deux sens, règle NRPT effective par suffixe, réponse du résolveur privé signé et refus hors droits. Rejouer sans certificat client pour le parcours Password et en liaison AD uniquement sur la fixture autorisée. Garder les cellules Npcap et témoin L2 distinctes.

La configuration existante valide le voisin IP/MAC via un binding signé. Sur un segment Ethernet ponté, le fabric réserve la MAC de ce binding au port client, ce qui exclut son ingress via le pont. Le test local `signed_router_bridge_rule_is_not_currently_expressible` rend cette limite explicite. La fixture Rust qui fait transiter un pont injecte le port et les ACL directement dans le fabric de test. Elle ne démontre pas un voisin physique sur le parcours signé. Aucun binding de substitution à créer.

L’application et la restitution CIM/NRPT, le certificat effectivement sélectionné par LocalSystem, le trajet Wintun/TAP, le retrait natif et le débit restent à observer sur les candidats. Un résidu DNS dont l’appartenance ne peut plus être prouvée après arrêt brutal est signalé et bloque une nouvelle activation V2. La preuve du traceroute et de la résolution native est distincte des fixtures. Aucune intervention sur AD, les bancs ou la production n’a été effectuée dans ce worktree.

La remise de cette tranche n’autorise pas la construction du candidat. La publication à chaud des seuls changements route/DNS L3 avec maintien des sessions L2 fait l’objet du sous-lot de transition suivant.
