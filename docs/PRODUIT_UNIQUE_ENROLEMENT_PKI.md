# Kermaria VPN — produit unique et politique d'enrôlement

## Décisions utilisateur

Un seul produit Windows, nommé **Kermaria VPN**, un seul installateur, une entrée dans les applications installées et un raccourci. Les versions font évoluer le logiciel ; LAB, préproduction, candidat et L3 actif ne sont pas des noms commerciaux ou des modes à imposer à l'utilisateur. Les identifiants techniques historiques peuvent demeurer internes lorsqu'ils protègent la compatibilité des données et des protocoles.

Pour HOME.BZH, **AD CS émet toutes les identités TLS VPN**, y compris pour les appareils hors domaine. Pour le produit générique, l'administrateur choisit l'autorité et le parcours d'enrôlement ; aucune CA locale ne doit être créée implicitement. Le SSO navigateur choisi pour HOME.BZH est Authentik. Les parcours Windows/Kerberos et compte utilisateur sont distincts ; un code d'activation n'est pas obligatoire.

## Parcours requis

| Déploiement | Authentification et enrôlement attendus |
|---|---|
| Installation administrée par GPO | Configuration de l'organisation fournie par l'administrateur ; authentification intégrée Windows/Kerberos ; création locale de la clé ; autorisation serveur puis émission AD CS. L'installation du MSI seule ne vaut pas autorisation VPN. |
| Installation manuelle sur domaine | Connexion Windows/Kerberos ou compte utilisateur selon la politique ; même identité de poste et mêmes règles serveur. |
| Installation manuelle hors domaine | SSO navigateur Authentik ou compte utilisateur ; émission via AD CS après autorisation, sans copie d'une clé privée depuis le serveur. Le mécanisme de délégation AD CS doit être explicitement défini et restreint. |

Le serveur décide des accès à partir des identités vérifiées et des règles administratives. Les administrateurs de la console ne se confondent pas avec les utilisateurs VPN. Les certificats et leur renouvellement doivent rester intégrés au logiciel, sans manipulation manuelle demandée à l'utilisateur final.

## État livré au 9 novembre 2026

**Kermaria VPN 0.5.0 est réinstallé sur RDC-07**, MSI signé par le certificat de signature AD CS HOME.BZH, code 0, une seule entrée Windows et le répertoire `C:\Program Files\Kermaria VPN`. Sources `b6375e94ef4bbb878449e0719942d83bbf768147`, MSI SHA-256 `17DD20D034809C4878BEBC0A83896B1EB44E92C920D30B7F2F87E6F3F6F2132C`.

L'interface regroupe connexion, identité/enrôlement, mises à jour et paramètres/diagnostic. Elle lit de vraies informations du service. La lecture IPC a été réalisée depuis la session locale non élevée de l'utilisateur autorisé : version 0.5.0, état Idle. Aucun succès Kerberos, SSO, enrôlement ou mise à jour disponible n'est fabriqué.

L'ancienne configuration pilote est conservée dans `C:\KermariaWave01\pilot-configuration-before-adcs` sous ACL privilégiées, mais n'est plus active. Les clés et journaux anti-rejeu n'ont pas été réinitialisés. Le service client est démarré ; l'updater est volontairement arrêté et passé en démarrage manuel tant qu'il n'a pas de configuration AD CS opérationnelle. Aucun tunnel ne s'est connecté automatiquement.

**Ne pas présenter les parcours GPO/Kerberos, compte utilisateur ou Authentik comme déjà livrés** : leurs capacités sont indiquées indisponibles. Le raccordement de ces parcours et la migration de confiance AD CS restent à réaliser. Le certificat pilote `CN=rdc-07`, émis par `Kermaria VPN SRV25 Pilot CA`, n'est pas réutilisé pour activer la nouvelle installation.

## Constat AD CS en lecture seule

Autorité : `KERMARIA-SRV-22.home.bzh\home-KERMARIA-SRV-03-CA`.

Les modèles publiés lus dans Active Directory comprennent Machine, WebServer, HOME-CodeSigning, RDP et CultureVap/SoftEther. Aucun modèle Kermaria dédié n'est publié. Machine et WebServer sont des modèles v1, minimum RSA 2048 et fournisseurs RSA SChannel. Le parcours actuel Kermaria exige ECDSA P-256 pour ses demandes clientes. Les modèles RDP, SoftEther et HOME-CodeSigning existants ne doivent pas être modifiés pour satisfaire ce besoin.

## Proposition concrète — première paire du domaine

La proposition suivante porte sur deux **nouveaux** modèles, sans changement des modèles existants, de GPO ou de groupes généraux du domaine :

| Propriété | KermariaVPNDevice | KermariaVPNServer |
|---|---|---|
| Usage | Authentification client TLS | Authentification serveur TLS |
| Clé | ECDSA P-256, CNG, non exportable | ECDSA P-256, compatible avec le relais natif |
| Identité | Construite depuis l'identité ordinateur AD ; pas de noms arbitraires fournis par un poste | Noms DNS/IP du service vérifiés dans la demande, uniquement pour SRV-25 |
| Population de la première paire | RDC-07 et SRV-25, pour le client et le pair passerelle | SRV-25 uniquement |
| Durée proposée | 30 jours, renouvellement à 7 jours restants | 90 jours, renouvellement à 30 jours restants |
| Droits | Inscription explicite des seuls comptes pilotes ; administration CA conservée | Inscription du seul serveur pilote ; administration CA conservée |

Ne pas accorder d'auto-inscription générale à Domain Computers pour cette première paire : une GPO d'auto-inscription existante pourrait alors élargir involontairement la campagne. L'extension par groupe sera une décision administrative distincte.

Le relais Rust actuel consomme une clé TLS serveur au format fichier : la compatibilité implique un stockage local protégé SYSTEM/Administrateurs et une politique d'export explicite pour cette seule clé serveur. La clé privée de la CA et les clés clientes ne sont jamais exportées. Ce point doit faire partie de l'approbation.

L'adaptation de l'identité cliente devra accepter une identité AD CS construite depuis AD et approuvée par empreinte/clé, sans supprimer les contrôles d'organisation, d'autorisation et de révocation. Remplacer seulement le certificat dans le profil actuel ne suffit pas : celui-ci attend un SAN URI Kermaria spécifique.

Les appareils hors domaine seront traités par le parcours d'enrôlement manuel authentifié et une délégation AD CS restreinte. Ne pas donner un droit général de fournir des identités arbitraires aux postes ni désactiver les contrôles de mappage fort AD CS. Ce volet n'est pas déclaré résolu par les deux modèles de la première paire.

## Intervention à approuver et retour arrière

**Cible nouvelle : AD CS / SRV-22.** Préparer les deux modèles dédiés, leurs ACL limitées et leur publication sur l'autorité. Aucune mutation AD CS n'a encore été réalisée dans cette reprise.

Avant modification : sauvegarder les métadonnées des modèles sources et la liste de publication de l'autorité. Retour : dépublier uniquement les deux nouveaux modèles, rétablir les ACL propres à ces nouveaux objets si nécessaire et conserver leurs objets et l'audit pour examen. Ne pas supprimer les certificats déjà émis ni restaurer un ancien journal anti-rejeu. Sur RDC-07, le client reste sans connexion tant que la nouvelle chaîne n'est pas installée et validée. L'autorité pilote ne doit pas être réactivée implicitement comme retour automatique.

L'approbation doit couvrir cette intervention PKI sur SRV-22, qui dépasse les deux machines de déploiement initiales SRV-25/RDC-07. La décision « AD CS pour HOME.BZH » est acquise ; l'approbation porte sur ces nouveaux modèles, leurs droits et la compatibilité de clé serveur.
