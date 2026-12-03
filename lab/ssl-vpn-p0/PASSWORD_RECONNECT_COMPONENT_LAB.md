# Recette temporaire du composant Password — SSL P0

## Portée et prévol

La recette vise uniquement `KVP-SSL-P0-CLIENT`, contrôlé par son reçu, son hôte et son commutateur Hyper-V privé. Elle ne modifie ni MSI, ni certificats, ni magasin de confiance, ni politique serveur. La révocation du compte serveur n'est pas exercée sans périmètre serveur distinct.

Le candidat est construit depuis une archive Git du commit `dad24c3c6080fb4a8826a3a5565f483184c40e67`, avec les métadonnées `1.0.16` / `1.1.0.16`. Ses sept binaires Kermaria sont signés avec le certificat indiqué par le propriétaire. Le test substitue uniquement `C:\Program Files\Kermaria VPN\Client\service\Kermaria.Agent.dll` : l'exécutable SCM et les autres dépendances restent ceux du MSI. Les dépendances projet sont inchangées entre le commit du MSI `9891957e` et `dad24c3c`, et le fichier `.deps.json` candidat est identique à l'installé. Cela ne remplace pas une qualification du MSI.

Le prévol relève les quatre services `KermariaVpnClientService`, `KermariaVpnClientPolicy`, `KermariaVpnClientTrayManager`, `KermariaVpnClientTunnel`, ainsi que l'updater, leurs dépendances, identités, commandes SCM, SDDL et SID. Il contrôle l'ACL du répertoire, les 204 fichiers du service, les signatures et le TAP. Toute divergence au moment de la substitution provoque un refus. Le journal de sonde TAP antérieur est conservé : il marque une incertitude sur les trois valeurs DNS IPv6 de découverte, après retour WMI 0 ; le dernier relevé montre TAP déconnecté et aucun DNS IPv4. Aucun processus de sonde ne doit être actif.

La sauvegarde `original.dll` est dans un répertoire P0 réservé à cette opération, ACL protégée SYSTEM/administrateurs. Son empreinte `8325C4CAFCA98DB15FFCF44C4E359170600FF69655957C677D5D1EB644D564F7`, sa signature et son flush ont été confirmés. Un reçu lie la sauvegarde, l'ACL du fichier et le candidat `ED567BADC200C4937EFF46DE8C7FD279E43184661226E6EB0C198176B58AB3FC`. Le journal de transaction est persistant. Les fichiers et les reçus restent conservés.

## Action et retour arrière

`Run-P0PasswordReconnectComponentLab.ps1` contrôle à nouveau le service et le TAP au repos, puis appelle `Invoke-P0ReconnectComponent.ps1 -Action Apply`. Seul le service tunnel est arrêté normalement. Avant substitution, les originaux, la sauvegarde et le candidat sont recontrôlés, un verrou exclusif est essayé et l'intention est journalisée. `File.Replace` substitue le DLL sur le même volume ; empreinte, signature et ACL sont relues avant le démarrage du tunnel. Les services conservent leurs noms, comptes, chemins et configurations SCM d'origine.

L'essai emploie le parcours produit et le coffre DPAPI existant, vérifie le transport TLS et un TCP source TAP, désactive uniquement l'adaptateur Hyper-V privé P0 pendant 20 secondes puis le réactive dans `finally`. Il exige ensuite un nouveau début de session et un TCP source TAP réussi. Le journal de coupure précède la mutation et permet de distinguer une réactivation attribuable à l'essai d'un état ambigu.

Dans le `finally` du lanceur, le transport est vérifié puis le DLL d'origine est restauré. La restauration refuse d'écraser un fichier dont l'empreinte n'est ni l'originale ni celle du candidat. Elle vérifie signature, ACL, inventaire de 204 fichiers, identité et état des services. Si une vérification échoue, elle conserve le journal et les sauvegardes et ne déclare pas le retour arrière réussi.

Si le lanceur est interrompu, ne pas rejouer le test. Relire les journaux du répertoire de staging, puis utiliser seulement si la propriété de la coupure est établie :

```powershell
.\lab\ssl-vpn-p0\Restore-P0ReconnectTransport.ps1 -EvidenceDirectory docs/evidence/ssl-vpn-final-client-20261202
.\lab\ssl-vpn-p0\Invoke-P0ReconnectComponent.ps1 -EvidenceDirectory docs/evidence/ssl-vpn-final-client-20261202 -Action Restore
```

Une absence de journal, une identité divergente, un fichier tiers ou une restauration non confirmée restent des blocages ; ne pas effacer de reçu ni remplacer un fichier ambigu. Le journal n'est pas un mécanisme de reprise automatique après panne de la VM : un opérateur doit alors utiliser la procédure ci-dessus et contrôler les preuves.

## Limites

**Incident du 2 décembre à 18:23 UTC :** la première substitution n'a pas franchi ses contrôles d'ACL. Le fichier original a été remis en place avec son empreinte et sa signature valides, mais l'ACL ne correspond pas au reçu. La tentative de rétablir l'ACL exacte a été refusée par Windows : « L’identificateur de sécurité ne peut pas être le propriétaire de cet objet. » Le service tunnel reste arrêté, le journal et les sauvegardes sont conservés. [Relevé et refus](../../docs/evidence/ssl-vpn-final-client-20261202/password-reconnect-rollback-refused.json). Ne pas rejouer le test ni effacer le journal ; une identité habilitée doit rétablir l'ACL du reçu, puis vérifier sa correspondance, le hash, la signature et l'état des services avant reprise.

Le test est une recette de composant temporaire sur une VM privée. Il ne valide pas une mise à niveau MSI, la restauration DHCP automatique, la reconnexion après révocation ou un déploiement de production. Les contrôles de fichiers ne sont pas atomiques face à un administrateur non coopérant ; l'exclusivité opérationnelle du banc est requise. L'essai ne doit pas être lancé si la sauvegarde, le journal, la signature ou l'état des services sont incertains.
