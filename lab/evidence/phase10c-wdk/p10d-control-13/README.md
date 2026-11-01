# Compilation WDK du contrôle de bail — LAB_ONLY

Sources figées `be1983605f4a78975dd69497501eeb3b19d89a49`, archive Git SHA-256 `824F0A295C43245201DD110CEBCEA8D40A0ADDC097B4013FDE48404FA3ED4E34`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` retournent tous 0. Les deux builds affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

Le projet compile 23 unités C, dont les IOCTL candidats KVA1/KVR1/KVX1 du contrôle de bail, l'ordre de fermeture qui conserve la claim jusqu'au drainage, et le helper d'indication de liaison **sans appelant**. Les tests avec doublures couvrent formats, demandeur simulé, révocation répétée, concurrence REVOKE/CLEANUP/CLOSE et refus persistant de TX/RX. `summary.json` et les journaux/binlogs conservent les diagnostics et empreintes ; le SYS Release de 27 648 octets vaut SHA-256 `9514040A454F633631DC7B7805759BEA673FE2ECFFBB7C4CB1FF456B6131D5A5` dans l'invité.

Aucun pilote n'a été installé ou chargé. Les callbacks NDIS, le jeton réel, l'admission serveur effective dans le service, la transition de lien, TX/RX et l'arrêt PnP ne sont pas validés par cette compilation.
