# SSL P0 — profil r5, connexion et restitution DHCP

**Suite à partir de 16:58 UTC :** après les observations ci-dessous, le responsable SSL a renouvelé explicitement le bail du TAP actif, puis l'a libéré manuellement après contrôle de son identité et de l'heure du bail. OFF a ensuite remis le client à `Idle` et déconnecté le TAP ; le DNS et la route du réseau VPN ont disparu, une adresse APIPA subsiste et le transport privé reste joignable. Ces actions ultérieures et leurs preuves sont détaillées dans le [suivi SSL](../ssl-vpn-final-20261202/SUIVI.md). L'automatisation par le client reste à implémenter et à qualifier. Les indications « aucun release » et « laissé connecté » ci-dessous décrivent exclusivement l'état du spécialiste au dernier relevé de 16:55:56 UTC.

## Résultat du 2 décembre 2026

Le propriétaire a indiqué la réactivation du compte et la publication de la politique r5. Le reçu de recette indique `applied`, révision 5, SHA-256 `678f0ee07667cc6e48d8432b9f48ac6071ad7c6f4f5d6b5674cd688f44f206d0`. L'export a relu l'application et son empreinte avant et après l'appel produit. L'API produit a exporté le profil L2/DHCP r5 ; le fichier serveur `C:\Kermaria-P0-Staging\ssl-p0-l2-r5.json` a le SHA-256 `84920B125254B8FC4C69F150427A1160C384F3838E7F1B93ACC28EBB6ABE6669`. Voir [reçu r5](p0-test-access-restored.json) et [export](local-export.json).

La première tentative de préparation d'import s'est arrêtée sur la précondition locale `Le service client est déjà actif ou en erreur.` La revue produit n'avait alors pas été appelée. Le service indiquait `Faulted`, dernier motif `authorization_denied_or_revoked`, TAP déconnecté et bail persistant. Ce motif historique ne prouve pas un refus des droits r5. Une commande produit `Disconnect` a été acceptée et le service est revenu à `Idle`, avec le même bail persistant. [État préalable](client-service-status-before-r5.json) · [déconnexion](client-service-disconnect.json)

La copie du profil a été comparée à l'export. Le service client a effectué la revue et confirmé `profile_imported` ; les empreintes de l'autorité et du serveur et l'URL de CRL ont été comparées à la cible attendue. Aucune validation TLS n'a été désactivée. Le profil de hachage `06933B8243B12883CA5F9DF68EC7A99B4101B09C21B6C1742CD667438DA10F20` a été sélectionné. [Import](client-import-r5.json)

La connexion avec l'identifiant rotaté a été acceptée par le service Windows 1.0.16 ; `Connected`, `tls_tcp`, TAP `Up` ont été relevés. `SessionStatus` reste `Unverified` pour L2. Un test TCP vers le pair sur le port 53 a réussi avec l'adresse source `198.51.100.100` ; deux tests ICMP ont échoué. Ces observations ne démontrent ni tous les flux L2 ni une restitution. [Connexion](client-service-connect.json) · [TCP et voisin](client-tap-traffic-r5.json) · [ICMP et bail](client-tap-connected-r5.json)

## Restitution : bloquée avant la libération

Avant ON, l'adresse DHCP `198.51.100.100/24`, le DNS `198.51.100.2` et les routes locales existaient déjà sur le TAP. Le relevé CIM indiquait alors le serveur DHCP et les dates du bail à `null`. Après ON, Windows indique le serveur DHCP `198.51.100.2` et une date d'obtention `16:50:51Z`, dans la seconde où le service a établi la connexion r5 ; le registre du TAP contient la même date. Ce sont des indices de renouvellement. Toutefois, la valeur correspondante du registre n'a pas été capturée avant ON, le journal DHCP opérationnel est désactivé et aucun événement DHCP System n'a été trouvé dans la fenêtre. La comparaison ne prouve donc pas l'attribution du bail préexistant à r5. [Avant ON](client-tap-before-r5.json) · [après ON](client-tap-connected-r5.json) · [journal opérationnel et registre](client-dhcp-events-r5.json) · [journal System](client-dhcp-system-events-r5.json)

Conformément à la précondition du propriétaire, **aucun `ReleaseDHCPLease` n'a été exécuté**. Aucune conclusion de restitution ne peut être tirée. Aucune réactivation supplémentaire de compte ou modification de politique n'a été effectuée.

## État laissé et commandes

Au dernier relevé à `16:55:56Z`, le client P0 était `Connected` sur `tls_tcp`, TAP `Up`, avec l'adresse et le DNS ci-dessus ; il a été laissé ainsi pour préserver l'état observé. [Dernier état](client-service-status.json) Le service CRL était `Running` au prévol [PKI](pki-server-observation.json). Les scripts ont contrôlé l'identité de la VM et les commutateurs privés ; aucune autre interface n'a été modifiée.

```powershell
.\lab\ssl-vpn-p0\Export-P0ClientR5.ps1 -EvidenceDirectory docs/evidence/ssl-vpn-final-client-20261202
.\lab\ssl-vpn-p0\Import-P0ClientR5.ps1 -EvidenceDirectory docs/evidence/ssl-vpn-final-client-20261202
.\lab\ssl-vpn-p0\Invoke-P0ClientService.ps1 -EvidenceDirectory docs/evidence/ssl-vpn-final-client-20261202 -Action Connect -CredentialVariant Rotated -ExpectedProfileHash 06933B8243B12883CA5F9DF68EC7A99B4101B09C21B6C1742CD667438DA10F20
```

Prochaine étape : obtenir une preuve d'attribution acceptable avec un état initial du bail et une trace DHCP exploitables, puis seulement reprendre l'essai de libération ciblée si les préconditions sont toujours satisfaites.
