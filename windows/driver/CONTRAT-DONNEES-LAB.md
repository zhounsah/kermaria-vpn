# Contrat candidat des données — LAB_ONLY

Ce contrat prépare les deux IOCTL synchrones `TX_PULL` et `RX_PUSH`. Il n'est pas raccordé au dispatch : les deux codes restent refusés, y compris après `BIND`. `kvp_data_status_lab.c` teste seulement la traduction des issues ; il ne valide ni session ni accès Windows.

## Résultats et annulation

`METHOD_BUFFERED` utilise un unique `SystemBuffer` côté pilote. Le noyau lit entièrement l'en-tête `KVK1` avant d'écrire une éventuelle réponse ; aucune adresse utilisateur ni IRP n'est conservée. `IoStatus.Information` représente uniquement des octets de sortie effectivement initialisés.

| Issue | NTSTATUS candidat | Information | Effet |
|---|---|---:|---|
| TX : une trame disponible | `STATUS_SUCCESS` | 60 à 1518 | Une trame brute copiée et retirée. |
| TX : file vide | `STATUS_SUCCESS` | 0 | Aucun retrait ; le service attend avec backoff borné avant une nouvelle demande. |
| TX : tampon trop petit | `STATUS_BUFFER_TOO_SMALL` | 0 | Aucun octet retourné ; la trame reste en tête. Le service alloue 1518 octets pour éviter ce cas. |
| RX : copie indiquée à NDIS | `STATUS_SUCCESS` | 0 | Une indication a été effectuée ; cela ne garantit pas sa réception par une application. |
| RX : destination filtrée, session ou demandeur non autorisés | `STATUS_ACCESS_DENIED` | 0 | Aucun retrait ni indication. |
| Adaptateur en pause ou indisponible | `STATUS_DEVICE_NOT_READY` | 0 | Aucun nouvel effet. |
| Format, version ou opération invalide | `STATUS_INVALID_PARAMETER` | 0 | Aucun effet. |
| Ressources insuffisantes | `STATUS_INSUFFICIENT_RESOURCES` | 0 | Aucun effet commis. |
| Annulation constatée avant tout effet | `STATUS_CANCELLED` | 0 | Aucun retrait ni indication. |
| Incohérence interne | `STATUS_INTERNAL_ERROR` | 0 | Échec fermé ; aucun contenu de tampon n'est retourné. |

Les appels ne mettent pas d'IRP en attente dans le pilote et ne proposent pas de notification de file. Une demande d'annulation n'annule pas rétroactivement une trame déjà retirée ou indiquée : après ce point, l'appel rapporte le résultat de l'effet. Le service prend en compte son jeton d'annulation entre appels et attend le retour d'un appel en cours avant de détruire ses ressources. La synchronisation avec `CLEANUP` et le retour d'une indication NDIS peuvent néanmoins prendre un temps non borné ; aucun délai d'arrêt n'est garanti. Le comportement réel de `CancelSynchronousIo`, de la fermeture de poignée et les codes Win32 résultants restent à tester en VM. Pour une demande sans tampon de sortie, la valeur Win32 de `lpBytesReturned` n'est pas exploitable ; le zéro indiqué dans le tableau est celui de `IoStatus.Information`. La file fournit désormais une issue interne distincte pour « vide » ; le pont historique retourne encore un statut NDIS générique et ne peut pas être directement raccordé à ce tableau.

## Admission et révocation à implémenter

Une future commande distincte d'admission pourrait porter l'ID PnP brut, la MAC, le LUID, la génération d'instance, une étiquette d'organisation et une identité de session. Le noyau devra comparer ID, MAC, LUID et génération à l'instance réellement réservée par cette poignée, sous protection de durée de vie, puis lier exclusivement l'état de session à ce contexte de fichier. Ces champs sont des sélecteurs : aucune valeur fournie par l'appelant, ni le seul SID, ne prouve une politique, une organisation ou une admission.

Le service de confiance devra d'abord valider le profil autorisé et la politique signée, établir QUIC/TLS avec vérification du certificat, puis obtenir la confirmation du serveur pour l'organisation, le hub, le port, la MAC et la session. Le serveur reste responsable de l'association signée et de ses contrôles. Le noyau ne vérifie actuellement ni signature serveur ni preuve de cette admission : l'autoriser sur la seule déclaration d'un client serait une délégation explicite au service privilégié, à documenter et à auditer avant toute activation. La représentation de l'organisation et le contrat d'admission doivent être communs au serveur et au service ; un hash seul ne vaut pas preuve.

La révocation devra fermer atomiquement l'admission TX/RX de la session et empêcher `KvpSend` d'ajouter des trames à l'ancienne session. `CLEANUP`, arrêt ou perte de QUIC, expiration/révocation de politique, Pause, Halt et perte du service doivent déclencher cette fermeture. Les opérations déjà admises peuvent terminer avant l'accusé de révocation ; cet accusé ne peut être donné qu'après leur drainage et la purge des copies/staging. Il ne peut pas annuler un effet déjà commis. Une session ultérieure utilise une nouvelle identité de session et ne récupère aucune trame ou demande précédente. Le pilote ne peut pas observer seul une perte QUIC ou un service suspendu : `kvp_session_lease_lab` modélise une échéance locale monotone bornée et renouvelable, mais ce module ne contrôle encore aucun effet TX/RX, ne possède pas de timer et n'est pas relié aux causes de révocation.

Le cycle Pause/Restart/Halt, notamment le retour `PENDING` et l'appel unique à `NdisMPauseComplete` sans course de durée de vie ni réentrée, reste non prouvé. Le modèle de ticket ne constitue pas un branchement NDIS. L'activation et les IOCTL de données restent refusés jusqu'à vérification de ces invariants et des tests Windows autorisés.
