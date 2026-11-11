# NDIS 0.8 - dossier Microsoft pour les essais Windows 11

Date : 11 novembre 2026 (Europe/Paris)

## Candidat prepare
- Source pilote WDK : 4c01fced533be7506e4fd05385712a3ad786bd9a.
- Variante : KermariaVpnLabManagedDataTrial (LAB_ONLY), Windows 11 Desktop x64 uniquement.
- CAB local : .codex\qualification\ndis080-microsoft-submission-20261111\Disk1\KVP_NDIS080_unsigned.cab
- Sous-repertoire interne du CAB : Driver (aucun fichier a la racine).
- Inclus : INF, SYS, CAT non signe, PDB du meme build.
- CAB SHA256 : 2C89266A36658987AFFFADA3C8FC63146456B3845E3E2BA8D7A969FCE325947F
- Manifest complet : .codex\qualification\ndis080-microsoft-submission-20261111\cab-preflight.json
- MakeCab code 0 ; Expand code 0 ; 4/4 fichiers extraits, empreintes identiques au build WDK.

## Fichiers sources
- INF SHA256 : 4A5124556A47CAFF9E86AEF829DE5CCD1FEB728E476546B27C5223BD9E0F6D31
- SYS SHA256 : 934482E87F57B5B337067045E98ACAF54529444224336916D3EFC61F64C92F55
- CAT non signe SHA256 : E97DB082C2875F7C076D6841B4FBFF51B3353844DD2139F2E666A962DF25D6E5
- PDB SHA256 : 481012EA16A76A6AC199D167113A64E5E378DA62447045C2499317F5512532B1
- Le controle de paquet en lecture seule confirme le catalogue non signe et la qualification noyau non etablie.

## Conditions externes restantes
- Inscription approuvee au Microsoft Windows Hardware Developer Program.
- Certificat EV valide associe a l organisation autorisee ; identite et engagements juridiques a valider par son representant.
- Signature EV du CAB, soumission Partner Center, telechargement du paquet retourne par Microsoft.
- Attestation : seulement Windows Desktop pour essais. Windows Server 2025 requiert HLK et signature Dashboard de pilote de peripherique.
- AUCUNE signature EV executee. AUCUNE soumission Microsoft effectuee.

## Recette apres obtention du paquet Microsoft
- Consigner ID de soumission et empreintes des fichiers retournes (le SYS/CAT peut changer car Microsoft les resigne).
- Confirmer signature Microsoft et appartenance INF/SYS au CAT sur la cible avec Secure Boot ON, sans TESTSIGNING.
- Installer le pilote uniquement par une procedure Windows PnP explicitement autorisee ; ne pas contourner les refus de creation du peripherique.
- Relever identite PnP, version, statut, service et chemin du SYS reellement charge.
- Ensuite seulement : trafic Ethernet natif et L3 simultane avec captures, puis deconnexion L2 sans perte L3.
- Sur l agent gere : valider DHCP, reenrolement apres changement LUID et configuration IPv4 statique, y compris echec et restauration.
- Aucun statut Connected, support Server ou livrable 0.8 ne doit etre deduit du CAB seul.

## Sources Microsoft
- https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation
- https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings
- https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/hardware-program-register

Etat : candidat CAB structurellement verifie, non signe EV, non soumis ; recette noyau et L2/L3 non terminees.
