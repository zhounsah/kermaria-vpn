# Recette réelle des trois moteurs natifs — 10 novembre 2026

**PASS laboratoire : WireGuard, IKEv2 et L2TP/IPsec, six cycles réels regroupés sur les mêmes binaires Windows.** Le lanceur a terminé avec `KVPN_NATIVE_EXIT_0`, sans événement `failed`. Le contrôle structurel des traces client et passerelle a réussi.

Source applicative figée : **`dd7dfcfda544efef87a549b4c9e759d9b0b44d50`**, branche `feat/client-protocols-20261110`. Le module observé dans Windows rapporte `1.0.0+dd7dfcfda544efef87a549b4c9e759d9b0b44d50`. Les empreintes des DLL/EXE testés sont dans [le manifeste public](final-public-binaries.json). Le code du contrôle de clôture WinRM est une évolution du banc, sans changement des binaires testés.

## Résultats

| Protocole | Windows → passerelle | Passerelle → Windows | Déconnexion normale | Révocation du droit signé |
|---|---|---|---|---|
| WireGuard | 3/3, deux cycles | 3/3, deux cycles | PASS | PASS, fermeture confirmée |
| IKEv2 | 3/3, deux cycles | 3/3, deux cycles | PASS | PASS, fermeture confirmée |
| L2TP/IPsec | 3/3, deux cycles | 3/3, deux cycles | PASS | PASS, fermeture confirmée |

Les sondes de chaque connexion suivent une négociation native observée, une interface liée au profil et une route vers le pair portée par cette interface. WireGuard exige la poignée de main du pair configuré ; IKEv2 exige le certificat machine et AES-256 ; L2TP exige une authentification PPP MS-CHAPv2 observée, les deux SA IPsec et le certificat de passerelle corrélé via WFP. L2TP en clair n’est pas accepté.

La révocation est celle du **droit de session Kermaria signé** : le fichier est remplacé par un droit invalide, le service le détecte, révoque la disponibilité et ferme ses ressources. Cette recette n’est pas un test de publication de CRL ni de révocation d’un certificat déjà engagé dans une SA.

## Pièces décisives

- [Validation synthétique des six cycles](final-validation.json).
- [Capture série Windows complète](final-windows-serial.jsonl), avec `connected`, `probe`, `disconnected`, `revoked`, `complete` et sortie zéro.
- [Observations de la passerelle](final-gateway.json), six vérifications ICMP inverses et réseau hôte avant/après inchangé.
- [Contrôle final dans Windows](final-windows-inspection.json) : Windows Server 2025 Standard, aucune route `/32` restante vers les pairs et aucune carte native active.
- [Validation locale et commandes](local-validation.txt) : 85 contrôles RAS, tests ABI/configuration/réseau simulé WireGuard, 22 contrôles de droits signés, matrice de sélection, régressions agent/client, catalogue WPF, compilations sans erreur ni avertissement et syntaxe des scripts.
- [Trois protocoles Linux réels](linux-three-protocols.json) et [comparaison du réseau hôte](linux-host-network.json), preuves distinctes de la recette Windows.

Après les déconnexions, les sondes vers les trois pairs ne réussissent plus. Le contrôle PowerShell retourne des exceptions d’émission ; elles ne sont pas présentées comme des statistiques de perte. L’absence des routes de pairs et des cartes natives actives est constatée séparément.

## Périmètre du laboratoire

VM locale QEMU/KVM **`KVP-NATIVE-LAB`**, UUID SMBIOS **`02012172-1452-4f8c-b8a0-a782ebac3b81`**, Windows Server 2025 Standard `10.0.26100`, x64. Elle utilise une surcouche qcow2 neuve d’une référence arrêtée, un TAP dans son espace réseau dédié et une carte virtuelle unique. La passerelle Linux partage seulement cet espace isolé, sans route par défaut, forwarding ou bridge physique. Les filtres de passerelle sont en refus par défaut.

La bibliothèque Windows est appelée par `NativeClientSession`, le même orchestrateur que celui sélectionné par le service client. Le lanceur est publié en self-contained, transporté par un média de laboratoire dont le manifeste RSA est vérifié avant exécution et lié à l’UUID de la VM. Son autorité P-256 est une délégation explicite du banc local ; ce n’est pas une preuve d’API serveur de droits en production. L’administration WinRM utilise uniquement le compte local généré pour cette VM, avec chiffrement NTLM des messages, vérification du nom/UUID et journal des opérations bornées. Aucun paramètre `TrustedHosts` ni protection Windows n’a été réduit.

La DLL WireGuardNT provient du SDK officiel 1.1 ; sa signature Authenticode a été vérifiée valide, éditeur WireGuard LLC. Les secrets du banc restent hors Git dans un répertoire privé de campagne. Aucun certificat de laboratoire n’est importé dans l’hôte.

**Aucune mutation HOME.BZH :** pas de commande sur SRV-24/25, UCG-Fiber, VLAN, SoftEther, GPO ou hyperviseur HOME.BZH. Les services VPN installés sur le poste ne sont pas mis à jour. Le dépôt principal et ses fichiers non suivis préexistants sont préservés. Le réseau Linux de l’hôte observé avant/après est inchangé.

## Limites conservées

Cette recette qualifie le chemin des moteurs **client Windows Server 2025 ↔ passerelle Linux de référence**, en L3. Elle ne constitue pas une pose MSI, un clic WPF natif, un essai SCM de panne/redémarrage, un test Windows 11, Secure Boot/HVCI/HLK, une mesure d’endurance ou de débit, ni une intégration serveur RRAS au moteur Rust Kermaria. Aucun GO production ni bridge Ethernet n’est annoncé.

IPHelper ne fournit pas de jeton de génération ou de suppression conditionnelle atomique des routes. La course avec un administrateur recréant une ligne identique reste une limite ; le contexte de cette recette est une VM exclusive. Les erreurs de nettoyage restent refusées/quarantainées, sans garantie universelle de propriété déduite d’une seule observation.

Les essais intermédiaires documentent des échecs corrigés, et ne sont pas agrégés en succès : taille de projection Server 2025, ordre des notifications RAS, familles IP disponibles, chemins PBK protégés, reprises implicites et normalisation de routes. Une tentative de montage en écriture avant arrêt confirmé a été refusée par NTFS ; aucun fichier n’a été modifié. La suite a utilisé l’administration authentifiée et des références arrêtées. La suppression de deux répertoires de compilation temporaires a été refusée automatiquement (`blocked by policy`) ; ils sont conservés et exclus du projet, sans nouvelle tentative équivalente.

## Rejouer le contrôle des preuves

```powershell
python -X utf8 lab/native-protocols/validate_native_evidence.py `
  --client lab/evidence/native-protocols-20261110/final-windows-serial.jsonl `
  --gateway lab/evidence/native-protocols-20261110/final-gateway.json `
  --output lab/evidence/native-protocols-20261110/final-validation.json
```

Ce validateur contrôle la cohérence des captures ; il n’authentifie pas leur provenance à lui seul. Le manifeste signé du média, les empreintes publiques, les contrôles de cible et les commandes originales complètent la preuve. Les scripts du banc sont dans `lab/native-protocols/` ; leurs chemins de runtime et le média Windows correspondent à la campagne locale, et doivent être explicitement réadaptés avant une nouvelle installation.
