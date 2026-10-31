#ifndef KVP_NDIS_DATAPATH_LAB_H
#define KVP_NDIS_DATAPATH_LAB_H
#include "ndis_lifecycle_lab.h"
#include "ndis_oid_lab.h"
#include "ndis_queue_lab.h"
#include "ndis_receive_lab.h"
/* LAB_ONLY. Entrée noyau non paginée et déjà autorisée, identité liée à
 * l'adaptateur par le futur endpoint. L'appelant maintient tous les objets en
 * vie. pause_ready signale uniquement la fin du travail actif : il ne suffit
 * pas à appeler NdisMPauseComplete sans résoudre la course au retour de Pause. */
NDIS_STATUS KvpDatapathReceive(KVP_LIFECYCLE *lifecycle, KVP_OID_STATE *oid,
    NDIS_HANDLE adapter, NDIS_HANDLE nbl_pool, const UCHAR *current_mac,
    const UCHAR *frame, ULONG length, int *pause_ready);
#endif
