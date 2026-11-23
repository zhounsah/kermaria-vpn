# Préparation des tunnels IPsec site-à-site

Le module compile un document administrateur en plan de configuration strongSwan. La commande `validate` retourne l’identifiant du tunnel et l’empreinte SHA‑256 de ses octets exacts. Ajouter ces deux éléments à `ipsec_tunnels` dans la politique commerciale et suivre la revue de publication habituelle.

```text
kvp-ipsec validate <tunnel.json>
kvp-ipsec prepare <authority.json> <tunnel.json> [<tunnel.json> ...]
```

`prepare` lit un descripteur local protégé. Son champ `files` contient les champs de `ProductionPolicyFiles` (`history`, `trust_anchor`, `trust_anchor_sha256`, `checkpoint`, `profile_sha256`). Les champs `journal` et `journal_secret_file` désignent le journal courant et le fichier binaire de sa clé. Tous les chemins du descripteur sont absolus. Le journal doit déjà correspondre à la publication courante. Il est ouvert avec le verrou exclusif habituel. Si un autre processus possède le journal, la commande échoue. La publication et le journal sont lus sans avancer leur révision.

Le plan JSON rapporte la révision, les empreintes dans l’ordre des tunnels, les sous-réseaux approuvés et les propositions effectives. Il contient les références de clés prépartagées ou de certificats. Les secrets et les clés privées restent dans le stockage de l’appliance. Le mode IKEv1 basé sur les politiques produit un `CHILD_SA` par couple de sélecteurs locaux et distants, avec 64 couples au maximum. Les identifiants de requête IPsec commencent à `request_id_base`. En mode basé sur les routes, le plan nftables filtre sur l’interface XFRM et les préfixes approuvés, même si les sélecteurs IKE sont globaux. `manual_routes` désactive la proposition de routes automatiques. Les tunnels soumis ensemble doivent utiliser des identifiants de requête et d’interface, des préfixes distants et des références de clés prépartagées distincts.

Le plan sert à la revue avant activation. Le service d’activation doit vérifier la politique courante, résoudre les noms distants et valider l’interface réellement utilisée, appliquer le filtrage et les routes exactes, puis vérifier le droit exclusif du nœud à porter l’adresse de service. Une décision HA doit s’appuyer sur le quorum et un fencing WAN/LAN observé depuis un composant indépendant.

[Référence swanctl](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html) · [Interfaces XFRM](https://docs.strongswan.org/docs/latest/features/routeBasedVpn.html) · [Expressions IPsec nftables](https://www.netfilter.org/projects/nftables/manpage.html)
