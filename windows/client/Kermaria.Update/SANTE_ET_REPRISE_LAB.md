# Santé après installation et reprise LAB_ONLY

Le résultat serveur `installed` n'est émis qu'après un code MSI zéro et les observations locales suivantes :

- le MSI conservé correspond à la taille et au SHA-256 de l'ordre signé ; Windows Installer rapporte un seul produit apparenté installé pour la machine, avec le `ProductCode` et la `ProductVersion` de ce MSI et de l'ordre ;
- Windows Installer rapporte les composants fixes de l'agent et de l'updater installés localement aux emplacements MSI attendus ;
- `KermariaVpnUpdate` est `RUNNING`, configuré en démarrage automatique, avec le binaire et l'argument SCM attendus ;
- `KermariaVpnLabAgent` est présent, arrêté, configuré en démarrage manuel ou désactivé, avec le binaire et l'argument SCM attendus, et aucun processus `Kermaria.Agent` n'est observé ;
- un seul miniport `ROOT\KERMARIAVPNLAB` est trouvé dans la classe réseau, sa version enregistrée est `0.0.1.4`, le gestionnaire PnP le rapporte démarré et sans problème, et son interface unique est observée `Down`.

Les chemins et GUID de composants sont ceux du MSI LAB actuel. Un répertoire d'installation personnalisé, une autre topologie de composants, un service ou une interface ambigus ferment le contrôle. Un état inconnu ou inaccessible produit `version_observed_health_unverified` et conserve le résultat local en attente ; une identité MSI non confirmée produit `installed_version_unconfirmed`. Le service ne publie pas `installed` et ne déclenche pas de rollback sur ces états. Si une instance précédente du client a déjà transmis un résultat avant ces contrôles, ce changement ne l'annule pas rétroactivement.

Cette preuve porte sur l'état d'installation observable au moment du contrôle. Les empreintes du MSI et la propriété des composants Windows Installer ne prouvent pas le contenu cryptographique de tous les fichiers installés. La version PnP ne prouve ni l'empreinte ni la signature du pilote ; le contrôle n'installe et ne modifie aucun pilote. L'état SCM `RUNNING` ne prouve pas un polling réseau fonctionnel. L'agent volontairement arrêté et le lien `Down` n'établissent ni `Connected`, ni session, ni trafic VPN. La préservation des identités et des configurations nécessite une vérification indépendante. Aucun de ces contrôles natifs n'a été qualifié sur une VM dans cette tranche.

## Reprise et rollback

Un état `launching`, un MSI retournant `3010` ou `1641`, une preuve de santé manquante, ou une version installée ambiguë reste en attente de réconciliation. Le client ne réexécute pas MSI et ne désinstalle pas le produit pour forcer le retour en arrière. Un retour MSI non nul peut être déclaré `failed` avec le résultat durable existant ; il ne prouve pas que Windows Installer a restauré l'état antérieur.

Un futur rollback automatique exige, avant toute action, tous les éléments suivants :

1. une autorisation de rollback explicite, signée, ciblée et anti-rejeu, liée au déploiement, à la version courante, à la version antérieure et à une politique de révocation actuelle ;
2. le MSI antérieur exact, déjà conservé dans un cache local dont la propriété, les ACL et les ancêtres sont contrôlés ; son handle doit rester ouvert contre l'écriture et la suppression, et son condensat, sa signature de paquet, sa signature Authenticode, son pin et son statut de révocation doivent être revalidés immédiatement avant usage ;
3. l'identité Windows Installer univoque de l'installation présente et du paquet antérieur, leur compatibilité de version et d'UpgradeCode, ainsi qu'une procédure MSI prouvée pour ce type de retour. Une mise à niveau majeure peut refuser un downgrade ; on ne doit pas conclure qu'une simple réinstallation du MSI précédent fonctionne ;
4. un verrou transactionnel, une preuve exclusive d'absence de session VPN, une stratégie éprouvée de préservation/restauration des identités et configurations, et un journal durable permettant de distinguer tentative, reboot, succès observé et état ambigu ;
5. un contrôle de santé indépendant après restauration et une remontée idempotente qui ne déclare `rollback_succeeded` qu'après ces preuves.

Le cache antérieur vérifié, l'autorisation de downgrade et la procédure MSI compatible ne sont pas fournis par le client actuel. **Le rollback automatique est donc refusé.** La recette manuelle ou la restauration d'une clone depuis un checkpoint vérifié reste sous responsabilité de l'opérateur. Une preuve native de rollback MSI limitée ne prouve pas que ces conditions sont satisfaites pour une mise à jour automatique quelconque.
