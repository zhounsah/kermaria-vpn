# Sonde CNG locale — 2 décembre 2026

`dotnet run --project lab/ipsec-s2s/CngSignatureProbe/CngSignatureProbe.csproj --artifacts-path .build-ipsec-cng-probe -c Release` : sortie PASS sur RDC-07 Windows. Le composant crée deux clés ECDSA P-256 éphémères avec `CngExportPolicies.None`, vérifie l'usage signature, signe un condensat SHA-256, vérifie la signature IEEE P1363 et refuse un condensat modifié ainsi qu'une autre clé. Aucune clé n'est exportée ou persistée.

Cette expérience teste l'appel .NET/CNG local et les refus de signature, pas un plugin strongSwan ni la clé machine non exportable du produit. Le contrat native `private_key_t`, le chargement du fournisseur, l'association au certificat, l'accès du service à la clé machine, les formats attendus par IKE, la révocation stricte et les essais sur le banc restent à développer et qualifier. Aucun fournisseur tiers ou changement du modèle de clé n'est introduit.
