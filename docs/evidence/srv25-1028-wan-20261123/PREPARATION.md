# SRV-25 — accès extérieur L2, préparation du serveur

Intervention du 23 novembre 2026. Périmètre autorisé pour le moteur Kermaria, la recette L2 sur RDC-07 et une seule entrée WAN distincte de SSTP.

- Sauvegarde privée des quatre fichiers de provisionnement avant mise à jour. Les MSI 1.0.27 et 1.0.28 sont disponibles dans le répertoire de maintenance protégé sur SRV-25. Empreintes et signatures vérifiées avant installation.
- Mise à niveau MSI en mode silencieux sous LocalSystem avec conservation des données. Code `0`, manifeste installé `1.0.28`, commit `bc5050939641f1f388fe76931a06cba5fcbf3fcf`. Le service de gestion répond en boucle locale. Le moteur est encore arrêté à cette étape.
- Les empreintes des journaux et des fichiers de l’autorité prélevées avant mise à niveau concordent après installation. Les processus RRAS, SSTP et le propriétaire de l’écoute TCP 443 correspondent à l’état initial.
- Le vérificateur public du 1.0.28 a confirmé la signature de la politique expirée de l’organisation principale et l’égalité du point de contrôle enregistré et de la révision 1. Aucun appel de signature effectué à cette étape. Le pont de la politique vise le VLAN 61 et sa carte est active. Le compte Windows utilisé sur RDC-07 correspond à une liaison AD L2 existante et à la MAC de l’une des cartes TAP installées.

La reprise et la recette interne attendent l’ouverture de la session administrateur de la console. Le fichier PFX existant exige un déverrouillage. Aucune entrée WAN ou DNS n’a été créée à cette étape.

## Préparation après intervention de l’administrateur

- Le wildcard importé a passé la validation de chaîne et un essai de signature RSA CNG sous LocalSystem. Sa clé est non exportable. La chaîne du DER public a aussi été validée sur RDC-07 avec les téléchargements de certificats désactivés.
- L’administrateur a ouvert une session de console locale. Pendant la sélection de l’autorité, des entrées concurrentes ont été détectées dans la fenêtre Bureau à distance. L’autorité publiait toujours la seule révision 1 au contrôle suivant et le moteur était arrêté.
- Une règle Windows limitée à RDC-07 a été ajoutée pour la recette interne sur TCP 18443. Vérifications après création des adresses exactes, du port, du programme et du maintien de SSTP. Aucune redirection WAN ni entrée DNS n’a été créée à cette étape.

## Reprise de l’autorité et premier essai L2

- La console locale a refusé de préparer la reprise sur SRV-25, qui conserve les artefacts publics de l’autorité principale. Le dépôt d’origine sur RDC-07 détient la clé de cette même autorité et le compte Windows correspond à son dépositaire. La revue exacte a été préparée par le CLI signé 1.0.28 et approuvée par l’administrateur.
- La révision 2, SHA-256 `6c79b192b6bc10c54f9cd3bb5f201b77504aa2a143cac367e215148d41f3f88a`, est valide jusqu’au 24 novembre à 09 h 42, heure de Paris. Les artefacts publics et le point de contrôle ont été vérifiés sur SRV-25. L’API authentifiée du moteur a ensuite confirmé la révision et l’empreinte. L’écoute interne TCP 18443 est effective. Le journal de politique a avancé de 274 à 548 octets dans le même fichier. SSTP/443 est resté dans son état initial.
- Le client RDC-07 a validé l’identité TLS interne. Le serveur a journalisé une ouverture de session et le TAP a reçu le bail `10.35.61.2/24`. Au contrôle suivant, le client affichait « Échec de la session », le TAP était déconnecté et aucune session n’était présente. Le test n’a pas établi de trafic stable ni validé les règles du routeur.
- Après le DHCP, la route par défaut du TAP avait une métrique totale inférieure à celle du Wi-Fi. Une route temporaire, uniquement dans ActiveStore, a été ajoutée sur RDC-07 pour maintenir le transport vers l’adresse interne exacte de SRV-25 sur le Wi-Fi. Aucun second établissement du tunnel n’avait encore été observé au dernier contrôle. Le DNS public et le WAN n’ont pas été modifiés.

## Connexion Ethernet directe et trafic interne

- Le profil local historique exigeait la révision 1. Plusieurs tentatives avec ce profil arrivaient jusqu’à l’admission et échouaient ensuite sur sa vérification. Le nouvel essai a utilisé la connexion Ethernet directe et le droit signé courant.
- À 10 h 29, l’API moteur confirmait une session AD L2 admise en révision 2. Le TAP avait un bail DHCP et la passerelle répondait 5/5 depuis cette interface. À 10 h 33, la session TCP et le bail étaient toujours présents et la passerelle répondait de nouveau 5/5.
- Une question DNS depuis l’adresse du TAP a obtenu une réponse valide du DNS attribué par DHCP sur le réseau serveurs routé. L’essai utilisait la route d’exclusion temporaire du transport. La vérification du refus par le routeur, le changement de réseau et le trafic depuis Internet restent à effectuer.
- Le client en connexion directe épingle désormais l’interface physique de son socket TLS via `IP_UNICAST_IF`. Les contrôles Winsock et de connexion Ethernet directe passent localement. Le test de mobilité avec un client installé reste à qualifier.
