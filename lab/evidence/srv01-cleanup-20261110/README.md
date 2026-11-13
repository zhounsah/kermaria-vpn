# Nettoyage des anciennes VM de test sur SRV-01

Le 10 novembre 2026, suppression effective de treize VM P10/RC2 et absence confirmée des 62 fichiers VHDX/AVHDX recensés dans leurs répertoires. Les checkpoints ont été fusionnés/supprimés par Hyper-V lors du retrait des VM ; les disques de base restants ont ensuite été supprimés explicitement.

Les noms supprimés et les résultats de contrôle sont dans `after.json`. Les manifestes avant/après complets sont conservés sur l'hôte dans `F:\KermariaVPN\CleanupEvidence\OffCopies-20261110` et `OldP10-20261110`. Ce sont des traces d'opération, sans sauvegarde des VM.

Contrôles : hôte et UUID SMBIOS attendus, identités VM exactes, chemins absolus bornés, absence de reparse points ; références des disques courants, checkpoints et chaînes parentes des autres VM vérifiées avant suppression. La référence déjà manquante de la VM distincte RDC-07 (`D:\rdc-07.home.bzh.vhdx`) a été laissée telle quelle.

Les VM WDK et V213 restent conservées en attente de clarification de leur inclusion. Les deux VM de la nouvelle campagne Speed8 et la production restent préservées. Les fichiers autres que les disques ne sont pas supprimés par cette opération.

Après le dernier lot, l'espace libre observé sur F: était de 4 300 875 890 688 octets. Ce n'est pas une mesure du gain total : la préparation du nouveau banc écrivait simultanément sur ce volume. La dernière étape seule a mesuré une hausse nette de 142 774 108 160 octets.
