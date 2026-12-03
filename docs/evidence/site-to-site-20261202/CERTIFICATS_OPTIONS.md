# Authentification certificat IPsec Windows — points à arbitrer

État au 2 décembre : le helper du moteur empaqueté refuse les demandes site-à-site à certificat avant toute connexion VICI (`75bef7b9`, fixture locale). Aucun certificat de pair valide, expiré ou révoqué n'a été testé nativement. La clé serveur créée par le parcours produit est une clé machine CNG ECDSA P-256 non exportable (`server/control-api/Kermaria.ControlApi/CommercialServerCertificateRequestApi.cs`). L'export de cette clé dans VICI ne respecte donc pas cette garantie.

Deux voies restent techniquement à instruire, sans décision prise :

1. Fournisseur strongSwan vers Windows CNG : adaptation du démon pour demander les signatures à la clé machine existante. Coût de développement et de maintenance élevé à préciser ; contrôle à établir sur droits du service, formats de signature, rotation et reprise.
2. Plugin PKCS#11 et module Windows compatible CNG : le code strongSwan contient `C_Sign` et VICI documente `load-token`. Aucun module permettant réellement d'utiliser la clé existante n'a été identifié ni qualifié ; compatibilité, sécurité, licence, redistribution, coût et maintenance sont inconnus. Une clé nouvelle placée ailleurs changerait le modèle de clé et nécessite arbitrage.

Le démon empaqueté actuel ne charge pas les plugins X.509/révocation nécessaires au parcours certificat. Le mode strict, les CRL, les certificats expirés ou révoqués, l'indisponibilité des informations de révocation et les retraits ciblés restent à prouver. Une validation de révocation du certificat MSI par Windows ne prouve pas celle du certificat IKE par strongSwan. Le contrat VICI consulté permet le retrait ciblé de clés et d'autorités, mais ne documente pas de retrait individuel pour `load-cert` ; un `clear-creds` global n'est pas acceptable pour une instance partagée.

Cette note n'approuve aucune modification du modèle de confiance, aucune dépendance nouvelle et aucune activation en production. Références locales : `strongswan-6.1.0/src/libstrongswan/credentials/keys/private_key.h`, `src/libstrongswan/plugins/pkcs11/pkcs11_private_key.c`, `src/libcharon/plugins/vici/README.md` dans `.codex/managed-router-work-20261130/`, et `server/control-api/Kermaria.ControlApi/WindowsPackagedSiteDaemon.cs` dans ce worktree.
