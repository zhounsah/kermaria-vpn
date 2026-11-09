# AD CS — groupe dédié et bascule de la première paire

L'utilisateur a autorisé la création et publication des deux modèles AD CS et demandé un groupe de sécurité dédié contenant les postes autorisés. Le périmètre exécuté est HOME.BZH, AD CS sur SRV-22, SRV-25 et RDC-07. Aucune GPO ni aucun modèle RDP, SoftEther, Machine, WebServer ou HOME-CodeSigning existant n'a été modifié.

## Objets AD réellement créés

Groupe global de sécurité **Kermaria VPN - Postes autorisés**, compte `GG_KVPN_Postes`, dans `OU=Groupes,DC=home,DC=bzh`. SID `S-1-5-21-1222060433-3777737910-2902868549-5611`. Membres initiaux et finaux : `RDC-07$` et `KERMARIA-SRV-25$`.

| Modèle publié | Usage et clés | Inscription |
|---|---|---|
| KermariaVPNDevice | Client TLS, ECDSA P-256 CNG, clé non exportable, identité ordinateur construite depuis AD ; 30 jours, renouvellement 7 jours | Groupe dédié |
| KermariaVPNServer | Serveur TLS, ECDSA P-256 CNG ; 90 jours, renouvellement 30 jours ; noms de service contrôlés | Compte SRV-25 uniquement |

Les modèles ont une ACL protégée : SYSTEM, administrateurs du domaine et de l'entreprise administrent ; les utilisateurs authentifiés lisent ; le droit spécifique d'inscription est limité comme indiqué. Aucun droit d'auto-inscription général n'a été donné aux ordinateurs du domaine. L'outil natif de l'autorité liste les deux modèles ; la réplication de leur présence et publication a été observée sur les trois DC.

Les premières étapes ont rencontré une contrainte de descripteur de sécurité puis un défaut de reconnaissance du modèle serveur. Le groupe primaire du descripteur, le KeySpec de signature et les identifiants OID ont été corrigés uniquement sur les nouveaux objets. Les tentatives et les anciens OID sans certificat émis sont conservés. CertSvc a été rechargé ; l'autorité est Running. Les relevés finaux confirment que les quatre modèles sources sauvegardés sont inchangés.

## Certificats réellement délivrés par AD CS

Autorité : `KERMARIA-SRV-22.home.bzh\home-KERMARIA-SRV-03-CA` ; racine SHA-256 `FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319`.

| Rôle | Sujet | SHA-256 du certificat |
|---|---|---|
| Client RDC-07 | CN=RDC-07.home.bzh | B0E4E6183D87F0D5AAD3ED1E006AFC97ACED194F605A9AB0BF45538A12E19F8C |
| TLS SRV-25 | CN=KERMARIA-SRV-25.home.bzh ; SAN DNS et IP 192.168.100.225 | CAB32FF8AE6C463911CB72E5089A2329EA64E30F0075D3CB26B3172EBEC0D113 |
| Pair passerelle SRV-25 | CN=KERMARIA-SRV-25.home.bzh | E4F07105C2B6FD1F90C423C51F8C9692A9FFC8D9B9E280CC32BCDCAD07743A0E |

L'inscription a utilisé l'identité système des ordinateurs. Les tickets du compte système ont été renouvelés après un refus lié aux droits d'inscription ; les mêmes demandes et clés ont été réutilisées. Les refus et réponses précédents sont conservés. Les clés clientes RDC-07 et passerelle ont la politique d'export `None`. La clé TLS serveur a été exportée uniquement dans un fichier local protégé SYSTEM/Administrateurs, conformément à la contrainte du relais approuvée. Aucune clé privée de CA ou de client n'a été exportée dans le chat, Git, les paquets ou les preuves.

## Logiciel et serveur basculés

**Kermaria VPN 0.5.1** est l'unique produit installé sur RDC-07. Sources `4d675340`, MSI SHA-256 `D3F692662FB9BA672D77A4902EAFC7B00092DB5977C9F86175149600000D9510`, code MSI 0. Le nom Windows, le raccourci et l'interface restent Kermaria VPN. La session normale de l'utilisateur autorisé peut lire et commander le service sans élévation.

SRV-25 utilise les certificats AD CS ci-dessus pour le transport et la distribution mTLS. Les quatre services concernés sont Running. Politique QUIC révision 8, configuration réseau révision 2. Les anciennes clés et journaux anti-rejeu sont conservés, sans réinitialisation. Les anciennes configurations pilote et certificats restent archivés ou présents pour examen ; ils ne sont pas les identités sélectionnées pour les connexions actives. La destruction des anciennes clés et le retrait complet des anciens magasins de confiance ne sont pas revendiqués.

La politique d'identité AD CS est explicitement configurée : OID du modèle dédié, suffixe DNS, chaîne épinglée, clé CSR/certificat identique, usages client et révocation. Le mode historique URI demeure strict en l'absence de cette configuration. L'application accepte les copies DER strictement identiques de la racine AD CS dans le magasin logique Windows, sans assouplir l'ambiguïté des certificats privés.

Le groupe AD est aussi vérifié par l'API lors de chaque émission de grant, pour le SID ordinateur associé au certificat client. Les recherches LDAP refusent les ordinateurs désactivés, non membres ou les erreurs d'annuaire. Les filtres SID et noms Unicode ont été vérifiés nativement : RDC-07 et SRV-25 membres acceptés ; le SID utilisateur donné comme ordinateur est refusé. La passerelle a obtenu ses grants sous SYSTEM avec cette configuration. Ajouter un autre poste au groupe autorise son inscription au modèle client mais ne remplace pas encore son affectation de profil et l'enrôlement applicatif.

## Révocation et premier scénario natif

AD CS publie sa CRL dans AD par LDAP. SRV-25 expose un miroir HTTP explicitement configuré, sans changement du CDP global de la CA : `http://192.168.100.225:18080/crl/adcs-home.crl`. Le point source doit correspondre exactement à celui du certificat. L'émetteur épinglé, la signature, les dates, le numéro de CRL et l'état de révocation restent vérifiés. Le miroir est actualisé par une tâche SYSTEM horaire ; son état initial est CRL 380, prochaine échéance du fichier observée au 12 novembre à 21:23 UTC. Il ne possède aucune clé de CA et n'émet pas de CRL.

Un scénario natif local, utilisateur **non élevé**, a réussi de **16:35:00 à 16:35:50, heure de Paris** :

1. Version 0.5.1, identité émise par AD CS, état Connected, adresse 10.244.25.1 et DNS de la carte Kermaria.
2. Réponse DNS système non mise en cache, résolution interne de SRV-25 et résolution Internet.
3. Connexion TCP à 192.168.100.217:445 avec source 10.244.25.1 choisie automatiquement, sans liaison forcée à l'adresse VPN. Aucune authentification SMB ou lecture de partage n'est revendiquée.
4. HTTPS vers example.com : réponse 200, validation système du certificat, aucun contournement TLS.
5. Déconnexion : Idle, zéro route via 10.244.25.2 et zéro carte VPN, DNS physiques et route par défaut 172.16.90.254 conservés, résolution interne encore fonctionnelle.

RDC-07 est laissé déconnecté, service client Running. L'updater reste arrêté et manuel : sa migration de contexte de certificat, ses renouvellements et les nouveaux parcours d'enrôlement restent à terminer. Kerberos utilisateur, compte utilisateur et SSO navigateur Authentik ne sont pas déclarés livrés. Aucune campagne de stabilité, reboot ou nouveaux postes n'a été ajoutée.

## Preuves et retour

Dossier : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\adcs-kermaria-20261109`.

Preuves : `result.json`, les deux relevés de modèles, `ca-final-loaded-templates.log`, `group-native-read-final.json`, `native-identity-validation.log`, `server-activation-result.json`, `client-activation-result.json`, `client-native-scenario.json`, `final-client-state.json`, `final-server-state.json`. Les journaux des échecs de préparation et reprises sont conservés séparément.

En cas de perte de connectivité, arrêt local du service client ; la carte et les routes qu'il détient sont nettoyées par leur propriétaire. Le retour des nouveaux modèles consiste à les dépublier en conservant objets, certificats et audit. Ne pas restaurer un ancien journal anti-rejeu ni réactiver implicitement l'autorité pilote. La politique de la première paire est temporairement bornée ; son renouvellement automatique n'est pas une fonction validée par ce scénario.
