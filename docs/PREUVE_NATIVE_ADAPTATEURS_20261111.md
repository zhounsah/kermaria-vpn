
## Qualification native Wintun du 11 novembre 2026

Le client KVP-SPEED8-CLIENT-20261110 est accessible avec l’identifiant restauré. Le scénario LAB_ONLY du fournisseur réel a confirmé création, renommage avec conservation du GUID, puis retrait de la carte. La carte Hyper-V initiale est conservée. Résultat final PASS, GUID de test ca1e4101-a5bd-6db6-1b06-8edb6b439eba, révisions 1 à 3 appliquées. Le premier passage a révélé une exception WMI pendant le retrait. Le fournisseur réessaie désormais les seuls états WMI NotFound et InvalidObject pendant une durée bornée de huit secondes. Un instantané en erreur ne confirme jamais une absence. Le même scénario a réussi après correction.

Cette preuve porte uniquement sur le cycle natif des cartes Wintun via le fournisseur et le journal réels. Elle ne valide pas encore le canal WSS mTLS déployé, le service SCM, le trafic VPN, les routes/DNS, Always On ou NDIS. Le checkpoint PRE-ADAPTATEURS-GERES-20261111 et les fichiers de recette restent identifiés sur la VM pour la suite du lot. Aucun changement des protections Windows.
