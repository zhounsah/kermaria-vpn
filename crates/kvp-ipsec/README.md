# Préparation des tunnels IPsec site-à-site

Dans la console Web commerciale, **VPN site-à-site** permet de gérer les brouillons par organisation. **Revoir l’autorisation** ouvre le cycle de politique de l’organisation. La revue utilise l’empreinte exacte du brouillon et requiert une autorité existante et son point de contrôle courant. **Exporter** télécharge le document exact et vérifie son empreinte. Les certificats sont référencés par les noms des fichiers déjà provisionnés sur l’appliance.

Le service Windows chiffre les clés prépartagées saisies dans la console avec DPAPI sous son identité de service. Une rotation change la référence incluse dans l’empreinte. À l’activation, le service transmet la clé par le subsystem SSH à clés hôtes épinglées. L’appliance l’enregistre dans le volume chiffré partagé et la charge dans strongSwan via VICI. Les réponses de l’API ne contiennent que la référence et les observations de session.

La console adresse les commandes d’activation et de désactivation au propriétaire HA inscrit. Seul l’état natif IKE et ESP lu via VICI permet d’afficher « Établi ». La colonne d’état ne remplace pas une mesure du trafic entre les LAN. Le [déploiement HA](../../ops/ipsec-ha/README.md) décrit les dépendances et la configuration au site.

Le module compile un document administrateur en plan de configuration strongSwan. La commande `validate` retourne l’identifiant du tunnel et l’empreinte SHA‑256 de ses octets exacts. Ajouter ces deux éléments à `ipsec_tunnels` dans la politique commerciale et suivre la revue de publication habituelle.

```text
kvp-ipsec validate <tunnel.json>
kvp-ipsec prepare <authority.json> <tunnel.json> [<tunnel.json> ...]
```

`kvp-ipsec vici-status <unix-uri>` lit les connexions VICI et les associations IKE/ESP du moteur sous Linux ou Windows. Utiliser un socket de gestion local protégé par les permissions de son répertoire et de son service, par exemple `unix://C:/ProgramData/VpnEngine/vici.sock` sous Windows. La commande ne transmet aucune opération d’écriture. Le client Windows refuse les adresses réseau et n’expose pas le rechargement intégral du démon, qui retirerait les connexions absentes du nouveau fichier.

`kvp-ipsec vici-probe-access <unix-uri> <32-hex-id>` exerce `load-conn` et `unload-conn` sur deux profils temporaires nommés en boucle locale. Utiliser un identifiant de recette unique. Le diagnostic vérifie les noms chargés après chaque opération et le retour à l’inventaire initial. Les profils n’initient aucune négociation et utilisent des identités sans certificat provisionné. Ce diagnostic ne crée aucune session VPN ni aucun service PPP.

La même sonde réserve et relit un pool IKEv2 `/32` au nom du bail de recette, puis le retire après avoir déchargé le profil. Pour la production, le fournisseur d’admission doit choisir et réserver l’adresse dans le plan du hub avant l’appel à `reserve_ikev2_address`. Il doit retirer l’accès et les associations du bail avant de libérer ce pool. Le contrôle de pool ne démontre pas que Windows a reçu une adresse en IKEv2.

Le contrôle natif `stage_ikev2_lease` associe la réservation à un profil répondeur avec deux certificats DER exacts, les deux adresses de transport et les sélecteurs du bail. Il attend un appelant qui possède le journal des baux, l’espace de noms VICI et le refus des données. `observe_ikev2_lease` vérifie l’identité, l’adresse et les sélecteurs de l’association, puis retourne les identifiants et les compteurs. Le fournisseur Windows doit encore attester le chemin noyau avant de donner accès aux données. `close_ikev2_lease` retire le profil et les associations avant de libérer la réservation. La sonde `vici-probe-certified-ikev2` exerce la préparation et le retrait en boucle locale avec des certificats de recette et sans clés privées.

`prepare` lit un descripteur local protégé. Son champ `files` contient les champs de `ProductionPolicyFiles` (`history`, `trust_anchor`, `trust_anchor_sha256`, `checkpoint`, `profile_sha256`). Les champs `journal` et `journal_secret_file` désignent le journal courant et le fichier binaire de sa clé. Tous les chemins du descripteur sont absolus. Le journal doit déjà correspondre à la publication courante. Il est ouvert avec le verrou exclusif habituel. Si un autre processus possède le journal, la commande échoue. La publication et le journal sont lus sans avancer leur révision.

Le plan JSON rapporte la révision, les empreintes dans l’ordre des tunnels, les sous-réseaux approuvés et les propositions effectives. Il contient les références de clés prépartagées ou de certificats. Les secrets et les clés privées restent dans le stockage de l’appliance. Le mode IKEv1 basé sur les politiques produit un `CHILD_SA` par couple de sélecteurs locaux et distants, avec 64 couples au maximum. Les identifiants de requête IPsec commencent à `request_id_base`. En mode basé sur les routes, le plan nftables filtre sur l’interface XFRM et les préfixes approuvés, même si les sélecteurs IKE sont globaux. `manual_routes` désactive la proposition de routes automatiques. Les tunnels soumis ensemble doivent utiliser des identifiants de requête et d’interface, des préfixes distants et des références de clés prépartagées distincts.

Le plan sert à la revue avant activation. Le service d’activation doit vérifier la politique courante, résoudre les noms distants et valider l’interface réellement utilisée, appliquer le filtrage et les routes exactes, puis vérifier le droit exclusif du nœud à porter l’adresse de service. Une décision HA doit s’appuyer sur le quorum et un fencing WAN/LAN observé depuis un composant indépendant.

Pour `mss`, `null` demande le réglage automatique, `0` désactive l’ajustement, et une valeur positive fixe la taille maximale de segment en octets.

[Référence swanctl](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html) · [Interfaces XFRM](https://docs.strongswan.org/docs/latest/features/routeBasedVpn.html) · [Expressions IPsec nftables](https://www.netfilter.org/projects/nftables/manpage.html)
