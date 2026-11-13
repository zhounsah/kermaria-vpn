# État du packaging 0.7.0 — 10 novembre 2026

> Mise à jour : le candidat a été publié sur SRV-25 à 20 h 43 Paris, catalogue révision 1 / séquence 1, sans rollout ni installation cliente. L'API retourne `publication_recorded`. Les profils natifs restent LAB_ONLY et leur intégration serveur Windows n'est pas déployée. Les détails ci-dessous constituent l'état de construction précédant cette publication.

**Candidat privé signé, non publié et non installé.** Les moteurs natifs restent soumis aux garde-fous LAB_ONLY ; les autorisations et profils natifs de production ne sont pas intégrés. Kerberos et les droits Kermaria restent le modèle demandé. Ne pas distribuer ce candidat avant intégration et qualification décidées par le responsable du lot serveur.

- MSI : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\client-protocols-20261110\candidate-0.7.0-r2\Kermaria-VPN-0.7.0.msi`
- SHA-256 : `7A72E2BBFB0791C733933763E4ABFE81633A84C71A5A01B0AE5E0B5EA83ED74B`
- Signataire : `77931DA59EA5084AA8538C084B816C2CBFEEA034`, signature Windows valide, même certificat que le MSI 0.6.1. Aucun horodatage de signature demandé.
- Source : HEAD `cc6dfd3f0e72385709f2790d36ea21b8800110a2`, worktree modifié au moment de la construction ; le manifeste consigne les empreintes des sources, y compris NativeVpn. Les modifications packaging ne sont pas commitées. Ce n'est pas un build d'un commit propre.
- Bibliothèque `Kermaria.NativeVpn.dll` version de fichier `1.0.7.0`, signée ; WireGuardNT 1.1 signé WireGuard LLC, empreinte `B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3`, licence SDK incluse. Wintun et sa licence sont également inclus.
- Contrôles hors installation : tables MSI et cinq services, UpgradeCode, séquence d'upgrade, entrée Run, absence de dossier ProgramData déclaré et de NativeLab/PFX/P12 ; signature MSI, manifeste, 1 319 fichiers, 21 sources NativeVpn et DLL signée vérifiés. Les fichiers ne comprennent pas les profils ni la PKI LAB_ONLY de la campagne. Le dossier de sortie est accessible uniquement à l'utilisateur, SYSTEM et Administrateurs selon son ACL observée.
- L'analyse des tables ne prouve ni préservation réelle des profils ni mise à jour/retour arrière en conditions réelles. La distribution par la console, l'installation et les connexions natives de production ne sont pas testées.

La première tentative s'est arrêtée avant signature sur un filtre de noms trop large pour `System.Private.*` ; filtre corrigé et seconde construction réussie. Voir `docs/MISE_A_JOUR_PROTOCOL_NATIVE_CANDIDATE_20261110.md` pour les commandes et limites.
