#ifndef KVP_NDIS_RX_BATCH_LAB_H
#define KVP_NDIS_RX_BATCH_LAB_H
#include "ndis_data_candidate_lab.h"
#include "kvp_data_v2_lab.h"
#if !defined(KVP_DATA_V2) || !KVP_DATA_V2 || !defined(KVP_LAB_REALDATA_TRIAL) || !KVP_LAB_REALDATA_TRIAL || !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE
#error RX batch requires the isolated V2 DATA_TRIAL candidate
#endif
typedef struct _KVP_RX_BATCH_POOL_LAB KVP_RX_BATCH_POOL_LAB;
typedef struct _KVP_RX_BATCH_JOB_LAB KVP_RX_BATCH_JOB_LAB;
#define KVP_RX_BATCH_POOL_JOBS 4u
/* Pool destruction requires complete external quiescence, including entrants. */
KVP_RX_BATCH_POOL_LAB *KvpRxBatchPoolCreate(NDIS_HANDLE miniport, NDIS_HANDLE nblPool);
VOID KvpRxBatchPoolDestroy(KVP_RX_BATCH_POOL_LAB *pool);
/* Writes only indices 20..26 and 28; caller owns the output array. */
VOID KvpRxBatchSnapshotCounters(KVP_RX_BATCH_POOL_LAB *pool, ULONG64 counters[KVP_DATA_V2_COUNTERS]);
/* Caller holds file/session and PnP reservations through Prepare. On success,
 * it owns one unique job and must call exactly one Submit after completion or
 * Discard after releasing file/session/dispatch references and completing the
 * IRP. Either can complete a pending Pause. Neither job nor inputs may be used after transfer. No FILE_OBJECT,
 * captured session, IRP, or user buffer is retained. Success acknowledges a
 * local copy, not delivery. Submit may run its callback before returning. */
NDIS_STATUS KvpRxBatchPrepareTrial(KVP_SESSION_STATE_LAB *session,
    KVP_INSTANCE_ENTRY_LAB *instance, const KvpDataV2FrameLab *frames,
    ULONG count, KVP_RX_BATCH_JOB_LAB **out);
VOID KvpRxBatchSubmit(KVP_RX_BATCH_JOB_LAB *job);
VOID KvpRxBatchDiscard(KVP_RX_BATCH_JOB_LAB *job);
#endif
