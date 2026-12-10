# NativeG1G2 · deux TAP Windows par TLS

Le parcours historique `tunnel` crée un Wintun et encode des paquets IP. Le mode `tap-tunnel` réutilise les certificats, la CRL, le moteur Rust et les sondes du même harnais, avec `ActiveEthernetSession.RunAsync` et deux TAP-Windows6 déjà présents. Le moteur de fixture utilise la politique signée et le fabric TLS/KVP3 existants. La voie ne crée ni adaptateur, ni route, ni DNS et ne change aucun pilote.

## Préparer une fixture approuvée

- Attribuer deux hôtes Windows **distincts**, isolés et hors domaine, avec un transport privé sur des cartes distinctes des TAP et un retour attesté. Enregistrer pour chaque hôte le nom invité, le SMBIOS, l’alias, le GUID, l’instance PnP et la MAC réelle du TAP. Confirmer deux MAC distinctes. Le code produit garde le contrôle de `tap0901.sys`, de son empreinte et de l’ouverture exclusive. Si le moteur cohabite avec l'un des pairs, ce banc doit déjà disposer de deux adresses de transport privées distinctes pour le pair et le moteur. Le validateur TLS refuse une source égale à la cible.
- Préconfigurer sur les deux TAP de fixture les deux adresses d’un même /30 privé. DHCP désactivé sur ces TAP, sans passerelle ni DNS. Documenter les adresses, routes et état média avant l’essai. Le harnais n’applique aucune configuration IP. Vérifier l’absence du pair hors TAP et l’absence de chemin de secours vers son adresse de données.
- Créer la nouvelle fixture dans un dossier protégé hors dépôt avec `g1g2_fixture.py … --tap-macs MAC_A MAC_B`, MAC en douze chiffres hexadécimaux. Le moteur vérifie la signature de la politique. Les deux certificats liés aux ports 1 et 2 du même VLAN sont conservés par rôle. Ne pas changer la MAC du TAP. Les fichiers de clés et le jeton de statut restent dans les espaces protégés de la fixture.
- Utiliser deux configurations `Mode=INDEPENDENT_LAB_FIXTURE_ONLY`, rôles `a` et `b`, avec `TapPnpInstanceId` en plus des champs historiques. Pour chaque rôle, renseigner la MAC, le GUID, l’alias, le couple IP de données, la source et la cible du transport, `Revision=1`, `Vlan=10`, le port signé correspondant, `DnsServers=[]` et l’URL CRL de la fixture. La cible TLS, le certificat serveur, les adresses de transport et l’URL de révocation proviennent du même assemblage. Faire admettre les binaires via le parcours LAB habilité.

## Exécution attendue sur le banc autorisé

1. Démarrer le moteur `g1_g2_native` et le diffuseur de CRL de la fixture par le parcours existant. Confirmer zéro session. Lancer `Kermaria.NativeLab.exe tap-tunnel CONFIG` sur chacun des deux hôtes. Exiger deux événements `tap_ready` en `tls_tcp` et deux admissions côté moteur. Relire le lien `Up`, le /30 et la route vers le pair via le TAP exact sur chaque hôte avant la première sonde.
2. Lancer les deux `serve-probes` sur les adresses TAP, puis `probe` dans chaque sens. Conserver les 20 résultats ICMP, l’écho TCP de 1 048 576 octets avec SHA-256 vérifié et les résultats des 100 datagrammes UDP de chaque sens. Pour la preuve ICMP liée explicitement au TAP, ajouter `ping -S ADRESSE_TAP_LOCALE ADRESSE_TAP_PAIR` sur chacun des deux hôtes. À défaut de route et d’adresse source attestées, le trafic n’est pas qualifiable.
3. Créer `stop-a` et `stop-b` dans leurs dossiers de fixture. Relever les événements `tap_media_restored` et `fixture_key_deleted`, les deux codes de sortie et zéro session moteur. Le harnais exige un arrêt demandé et la restitution de l’état média initial. Comparer les réglages réseau avant/après, contrôler l’arrêt des écouteurs de sonde bornés par `MaximumSeconds` et refermer le moteur par son marqueur. L’expiration seule du client ne valide pas OFF.

## Vérification du 11 décembre 2026

Base `7ebb19cc80130979a41fcbfc374724cc6504b2b2`, builds locaux Windows x64, sans MSI. Le projet .NET Release compile avec zéro avertissement et zéro erreur. Le moteur de fixture Rust compile avec la feature existante `lab-tools`.

Empreintes SHA-256 des sorties locales non signées. Le code .NET de la variante se trouve dans la DLL chargée par l’apphost.

| Fichier | SHA-256 |
| --- | --- |
| `Kermaria.NativeLab.dll` | `C4D19E0F752C7FE20A9D0112F3AA02A069C25ED6C9FAFFF5031A855D05CFAA7A` |
| `Kermaria.NativeLab.exe` | `034D9B6504A05723A044FA62609DC33A0804371F3E3194963CF7CEB55A6A1C1E` |
| `g1_g2_native.exe` | `7CC8E4938C9A27C15A54FB952D243A406F3E2471DDA97ADED300C8E549572446` |

```powershell
dotnet build lab/ssl-tls/NativeG1G2/NativeG1G2.csproj -c Release --artifacts-path .tmp/two-tap-client --nologo
cargo +stable-x86_64-pc-windows-gnu build --locked --offline -p kvp-server --features lab-tools --example g1_g2_native
& .\target\debug\examples\g1_g2_native.exe --check-independent-lab-fixture $FixtureDirectory
```

Le moteur a accepté en lecture seule la politique de deux MAC de type TAP `00FF…`, puis refusé une modification de MAC sur le document signé. La fixture Wintun d’origine garde les deux MAC historiques et passe la même vérification. Zéro, multicast, doublon et mauvais format sont refusés avant la génération. Ces contrôles n’ouvrent aucun handle TAP ni socket et ne modifient aucun journal moteur.

Deux TAP Windows, admission TLS effective, trafic dans les deux sens et OFF restent à jouer nativement. Même après un succès, le périmètre serait un fabric L2 de fixture, avec des IPv4 statiques. Le pont Npcap physique, DHCP, les MSI et le client graphique ont leurs propres recettes.
