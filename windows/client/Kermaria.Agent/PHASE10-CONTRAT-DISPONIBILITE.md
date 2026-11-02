# Proposition de contrat de disponibilité LAB_ONLY

État sur `782c91f` : proposition pour coordination avec le chantier pilote. Aucun IOCTL de disponibilité ou de lien n'est défini ici. Le chemin SCM réel interrompt la session avant `KVA1` tant que ce contrat et sa validation ne sont pas intégrés. Les pompes et le codec existants restent testables avec des doubles.

## Éléments à convenir avec le pilote

L'attestation locale doit être liée au handle de contrôle authentifié par SID de service, à l'identité de l'instance et sa génération PnP, au nonce du bail noyau et à l'identifiant de session KVP3 attribué par le serveur. Il faut une génération de disponibilité propre à chaque cycle Pause/Restart et retrait, distincte de toute hypothèse sur la persistance de la génération PnP. Les tailles, octets, codes IOCTL, accusés et règles d'atomicité restent à définir conjointement avec le chantier A ; les noms ci-dessous décrivent des intentions, pas un protocole existant.

1. Vérifier l'identité PnP, établir TLS 1.3/mTLS et valider l'admission KVP3, sa politique et son expiration.
2. Réserver les ressources et établir un bail local borné ; préparer les pompes TX et RX sous cette même session. Définir avec A un état de préparation qui ne dépend pas de la réception d'une trame Windows alors que le lien est encore déconnecté.
3. Attester explicitement au noyau l'admission courante et la disponibilité des deux consommateurs, avec leurs identifiants et générations. Le pilote ne doit publier Connected qu'après sa propre vérification atomique du bail, de l'instance, de l'epoch et des ressources. Les champs venant du service ne constituent pas à eux seuls une preuve cryptographique de politique.
4. À la perte de QUIC, expiration, erreur des pompes, arrêt ou révocation, fermer immédiatement l'admission ; Pause, Halt et retrait doivent également la révoquer côté noyau. Une réponse tardive d'une ancienne session ou un renouvellement concurrent ne doit jamais la réactiver. Définir l'ordre de révocation et de drainage avec A avant activation réelle : les IOCTL synchrones existants ne sont pas annulables en cours d'exécution.
5. Reconnexion seulement après fermeture et drainage confirmés de l'ancienne session, avec nouvelle admission et nouvel epoch. En cas de résultat ambigu ou de drainage non confirmé, rester fermé ; ne pas lancer une seconde session en parallèle.

`TX_PULL` confirme uniquement la remise d'une copie locale au service. Une écriture QUIC confirme au plus l'acceptation locale par le transport ; aucune ne prouve la réception ou la livraison à la pile distante. `RX_PUSH` accepté signifie une mise en traitement locale, pas une livraison confirmée à Windows. Les compteurs et journaux doivent conserver ces distinctions et ne jamais contenir de clés, nonce de bail ou certificat privé.

## Limites actuelles

Le pilote ne dispose pas encore du contrat d'admission de lien exploitable ; aucun lien Connected, ARP, ICMP ou transfert NDIS réel n'est validé. La session SCM est volontairement à tentative unique : le mécanisme de reconnexion reste à implémenter après accord sur le drainage et les acquittements de révocation. À l'arrêt d'une direction, à l'échec de renouvellement ou à l'annulation, le service demande KVX1 avant d'attendre le drainage de l'autre pompe, puis réessaie lors de la fermeture. Le premier KVX1 peut être occupé, échouer ou rester bloqué par un IOCTL en cours ; le service journalise une réponse confirmée ou non confirmée et conserve le bail borné comme ultime limite. La révocation immédiate et la sûreté de cette concurrence restent à qualifier dans le pilote Windows.

Les compteurs de fin de session `tx_pull`, `quic_write`, `quic_read` et `rx_push` mesurent respectivement les opérations locales terminées de chaque étape ; aucun ne confirme une livraison distante. Les tests de bout en bout entre pompes et IOCTL utilisent des doubles, sans périphérique ni session QUIC réelle.
