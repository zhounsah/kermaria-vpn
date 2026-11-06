# Preuves natives Rust Windows Community HOLD — LAB_ONLY

Ces cinq relevés proviennent du probe Rust Release, feature `lab-probe` seule,
exécuté par `windows/Invoke-RustCommunityHeldLab.ps1` dans la seule VM DEV
`KVP-P10-SERVER` sur `KERMARIA-SRV-01.home.bzh`. Ils ne sont pas des mocks.
Les parseurs, DACL et tests avec faux backend locaux sont documentés séparément.

Chaque scénario final exige `Passed=true`, baseline restaurée, zéro backend
OpenVPN et zéro nouveau répertoire de secret. `backend-exit` et `owner-wait`
ont volontairement un code probe non nul ; le banc contrôle la cause attendue.
Le scénario mauvais mot de passe ne déclare aucun HOLD ni connexion.
Les marqueurs regroupent stdout puis stderr ; leur ordre n'est pas une chronologie
entre les deux flux. Les dates sont celles de l'horloge invitée.

Tous les relevés doivent porter le même SHA-256 du probe :
`D3D38F3931BC84949CE09583582BE4E7F21245A872E80D8B123C84894400A5D7`.
Le contrat, les commandes, les erreurs intermédiaires et les limites sont dans
[le rapport](../../WINDOWS_RUST_COMMUNITY_HELD_20261106.md).
Aucun mot de passe, clé, certificat privé ou contenu de profil n'est conservé.
