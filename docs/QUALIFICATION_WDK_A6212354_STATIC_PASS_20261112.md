# Kermaria VPN 0.8 ÔÇö qualification WDK statique du commit a6212354

Date : 12 novembre 2026, Europe/Paris.
Plateforme : KVP-WDK-BUILD-LAB (VM Windows 11 x64 sur KERMARIA-SRV-01.home.bzh).

## Portee
- Source figee : a6212354baf655751d26b7d47de0a9129cb55c1a.
- Variante : KermariaVpnLabManagedDataTrial / Release x64 / WDK 10.0.26100.0.
- Build MSBuild Release x64 : PASS, code retour 0, run du 12 novembre 2026 a 11 h 14.
- InfVerif /w /v : PASS, code retour 0 (INF is VALID).
- Inf2Cat /nocat /os:10_GE_X64,Server2025_X64 : PASS, code retour 0, 0 erreur, 0 avertissement.
- Inf2Cat /os:10_GE_X64,Server2025_X64 : PASS, code retour 0, CAT genere non signe.

## Provenance de Inf2Cat
- Le seul Inf2Cat installe se trouve dans le dossier Windows Kits 10/bin/10.0.26100.0/x86. Son PE est AMD64 (0x8664), et non ARM64.
- Son SHA256 correspond exactement au fichier c/bin/10.0.26100.0/x86/Inf2Cat.exe du package Microsoft.Windows.WDK.x64 10.0.26100.6584 sur NuGet officiel.
- Le package NuGet a ete telecharge depuis api.nuget.org et verifie avec dotnet nuget verify --all (PASS, code 0). Il porte les signatures auteur Microsoft et depot NuGet.org.
- Le statut Authenticode propre au fichier Inf2Cat dans Windows est UnknownError : chaine Windows Internal Build Tools CodeSign non approuvee comme racine par ce poste. Aucune autorite de confiance ni magasin de certificats Windows ne fut modifie.
- Package NuGet original SHA256 : C393D03DFB640B5C92F546B32F6770EF68CD3AAF691956E7D66D8E2C28A1B55E.
- Inf2Cat exe SHA256 : B594728D38B271979367ABC8060A971B8E42422738009BE126710B1F5DD0FCBC.

## Empreintes des artefacts
| Artefact | Taille | SHA256 |
|---|---:|---|
| SYS non signe | 73 216 octets | B9281D44BF685A4A7DDDB13541CE67C22DCD3730E4226AB4EAD64A8E808F9082 |
| INF | 1 476 octets | 4A5124556A47CAFF9E86AEF829DE5CCD1FEB728E476546B27C5223BD9E0F6D31 |
| CAT non signe | 1 342 octets | 4F17A21769B89D4EE2BEE1F88CC55ECFF5C8CBB321EDA7BC12672DB1A3CA6C95 |
| PDB | 905 216 octets | 674B56DA6B34B3EE0364FABA3954C5B66F01A17B3A11E3D85BED10126B7D53F4 |

## Preuves et fichiers
- VM : C:\LAB_ONLY\KVP-WDK-MANUAL-A6212354-20261112-111425\package\ (SYS, INF, CAT).
- VM : C:\LAB_ONLY\KVP-WDK-MANUAL-A6212354-20261112-111425\inf2cat-verified-20261112\ (journaux nocat, generation CAT et qualification-final.json).
- RDC-07 : C:\Users\zhounsah\Downloads\KVP-WDK-MANUAL-A6212354\WDK-NUGET-VERIFIED-20261112.txt.
- Rapport machine final dans la VM SHA256 : AC149F908D308E106B53F65058A2BBCB774EE7C1942CEC9E7AC932114E071F03.

## Limitations / NO-GO
- Le catalogue est non signe ; aucune attestation Microsoft, signature noyau ou certification WHQL n est prouvee.
- Aucune installation ou mise a jour de pilote, ni chargement de la nouvelle version.
- Aucun test natif NDIS, L2/L3 simultane, ARP ou ICMP n a ete realise dans cette campagne.
- Aucun changement de Secure Boot, TESTSIGNING, certificats de confiance, configuration reseau ou checkpoints.
- Conclusion : PASS-WDK-STATIC-UNSIGNED. Le pilote ne peut PAS etre considere comme pret pour la production.
