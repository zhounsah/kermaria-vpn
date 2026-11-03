/* LAB_ONLY detached candidate; no active control dispatcher calls this. */
#include "ndis_rx_worker_lab.h"
#include "ndis_receive_lab.h"
#define KVP_RX_WORK_TAG 'wPvK'

typedef struct _KVP_RX_WORK_ITEM_LAB {
    KVP_RX_RETIREMENT_LAB *owner;
    KVP_RX_RETIREMENT_WORKER_TICKET worker;
    KVP_ADAPTER_WORK_REF_LAB adapter;
    KVP_RX_RETIREMENT_TICKET stage;
    NDIS_HANDLE workitem;
} KVP_RX_WORK_ITEM_LAB;

NDIS_IO_WORKITEM_FUNCTION KvpRxWorkerCallbackLab;
_Use_decl_annotations_
VOID KvpRxWorkerCallbackLab(PVOID context, NDIS_HANDLE workitem)
{
    KVP_RX_WORK_ITEM_LAB *job = (KVP_RX_WORK_ITEM_LAB *)context;
    KVP_ADAPTER_PAUSE_TICKET_LAB pause = {0};
    KVP_RX_RETIREMENT_TICKET effect = {0};
    UCHAR frame[KVP_RX_DETACHED_MAX];
    ULONG length = 0;
    ULONG max_total = 0;
    UINT written = 0, needed = 0;
    NDIS_STATUS status;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *link_effect=NULL;
#endif
    /* NDIS dequeues the item before callback entry. */
    NdisFreeIoWorkItem(workitem);
    status =
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        KvpRxRetirementTakeTrial(job->owner,frame,sizeof(frame),&length,&job->worker,&job->stage,&effect,&link_effect);
#else
        KvpRxRetirementTake(job->owner, frame, sizeof(frame), &length, &job->worker, &effect);
#endif
    if (status == NDIS_STATUS_SUCCESS) {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        /* Stable effect storage transferred from the exact stage. No file
         * or old session is dereferenced here. Reserve was counted before
         * staging; this final validation linearizes the indication start. */
        if (link_effect && link_effect->instance==job->worker.instance &&
            link_effect->resources==job->adapter.resources && link_effect->miniport==job->adapter.miniport &&
            KvpDataCandidateEffectCurrentTrial(link_effect) &&
#else
        if (
#endif
            KvpOidQuery(&job->adapter.resources->oid, OID_GEN_MAXIMUM_TOTAL_SIZE,
                &max_total, sizeof(max_total), &written, &needed) == NDIS_STATUS_SUCCESS &&
            written == sizeof(max_total) && max_total != 0 && length <= max_total &&
            KvpOidAcceptDestination(&job->adapter.resources->oid, frame, job->worker.instance->mac) &&
            KvpRxIndicateCopy(job->adapter.miniport, job->adapter.resources->rx_nbl_pool, frame, length)
                == NDIS_STATUS_SUCCESS)
            KvpOidRecordRxSuccess(&job->adapter.resources->oid, frame, length);
        else KvpOidRecordRxDiscard(&job->adapter.resources->oid);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        if (link_effect) {
            /* RESOURCES means NBL ownership has already returned with the
             * indication; only now release the typed effect and its pin. */
            if(KvpDriverTrialEffectDispose(link_effect)!=NDIS_STATUS_SUCCESS) return;
        }
#endif
        NdisZeroMemory(frame, sizeof(frame));
        if (KvpRxRetirementRelease(job->owner, &effect) != NDIS_STATUS_SUCCESS)
            return; /* invariant violation: retain references, fail closed */
    }
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    else (VOID)KvpRxRetirementDiscard(job->owner,&job->stage); /* cancel only this committed stage on expiry/revoke */
#endif
    if (KvpAdapterCandidateWorkFinish(&job->adapter, &pause) != NDIS_STATUS_SUCCESS)
        return; /* invariant violation: retain owner/adapter references */
    if (KvpRxRetirementWorkerRelease(job->owner, &job->worker) != NDIS_STATUS_SUCCESS)
        return; /* no Pause completion with a live worker pin */
    NdisZeroMemory(job, sizeof(*job));
    ExFreePoolWithTag(job, KVP_RX_WORK_TAG);
    /* May cause Halt and free adapter. No owner, job or IRP access follows. */
    KvpAdapterCandidatePauseComplete(&pause);
}

NDIS_STATUS KvpRxWorkerSubmit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *stage,
    const KVP_RX_RETIREMENT_WORKER_TICKET *worker)
{
    KVP_RX_WORK_ITEM_LAB *job;
    KVP_ADAPTER_PAUSE_TICKET_LAB pause = {0};
    KVP_RX_RETIREMENT_WORKER_TICKET private_worker = {0};
    NDIS_STATUS status;
    if (!owner || !stage || !worker || stage->owner != owner || worker->owner != owner ||
        !worker->instance || KeGetCurrentIrql() > DISPATCH_LEVEL)
        return NDIS_STATUS_INVALID_DATA; /* invalid input transfers nothing */
    /* Rotate before any fallible allocation: a duplicate must never discard
     * the stage already owned by a concurrent successful Submit. */
    status = KvpRxRetirementWorkerTransferToSubmit(owner, worker, &private_worker);
    if (status != NDIS_STATUS_SUCCESS) {
        if (status == NDIS_STATUS_PAUSED || status == NDIS_STATUS_RESOURCES) {
            (VOID)KvpRxRetirementDiscard(owner, stage);
            (VOID)KvpRxRetirementWorkerRelease(owner, worker);
        }
        return status;
    }
    job = (KVP_RX_WORK_ITEM_LAB *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*job), KVP_RX_WORK_TAG);
    if (!job) {
        (VOID)KvpRxRetirementDiscard(owner, stage);
        (VOID)KvpRxRetirementWorkerRelease(owner, &private_worker);
        return NDIS_STATUS_RESOURCES;
    }
    NdisZeroMemory(job, sizeof(*job));
    job->owner = owner; job->worker = private_worker; job->stage=*stage;
    if (!KvpAdapterCandidateWorkAcquire(private_worker.instance, &job->adapter)) {
        (VOID)KvpRxRetirementDiscard(owner, stage);
        (VOID)KvpRxRetirementWorkerRelease(owner, &job->worker);
        NdisZeroMemory(job, sizeof(*job)); ExFreePoolWithTag(job, KVP_RX_WORK_TAG);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    status = NDIS_STATUS_RESOURCES;
    job->workitem = NdisAllocateIoWorkItem(job->adapter.miniport);
    if (job->workitem) {
        status = KvpRxRetirementCommit(owner, stage, &job->worker);
        if (status == NDIS_STATUS_SUCCESS) {
            NdisQueueIoWorkItem(job->workitem, KvpRxWorkerCallbackLab, job);
            /* Callback may have freed job before queue returns. */
            return NDIS_STATUS_SUCCESS;
        }
        NdisFreeIoWorkItem(job->workitem);
    } else (VOID)KvpRxRetirementDiscard(owner, stage);
    if (KvpAdapterCandidateWorkFinish(&job->adapter, &pause) != NDIS_STATUS_SUCCESS)
        return NDIS_STATUS_FAILURE; /* keep references on invariant failure */
    if (KvpRxRetirementWorkerRelease(owner, &job->worker) != NDIS_STATUS_SUCCESS)
        return NDIS_STATUS_FAILURE;
    NdisZeroMemory(job, sizeof(*job)); ExFreePoolWithTag(job, KVP_RX_WORK_TAG);
    KvpAdapterCandidatePauseComplete(&pause);
    return status;
}
