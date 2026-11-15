/* LAB_ONLY: preallocated, per-adapter RX; no IOCTL or miniport wiring here. */
#include "ndis_rx_batch_lab.h"
#include "ndis_receive_lab.h"
#define KVP_BATCH_TAG 'bPvK'

typedef struct _KVP_RX_BATCH_FRAME_LAB {
    UCHAR bytes[KVP_DATA_V2_MAX_FRAME];
    ULONG length, selected;
    PMDL mdl;
    PNET_BUFFER_LIST nbl;
} KVP_RX_BATCH_FRAME_LAB;
struct _KVP_RX_BATCH_JOB_LAB {
    KVP_RX_BATCH_POOL_LAB *pool;
    ULONG state, count;
    KVP_TRIAL_EFFECT_LAB effect;
    KVP_ADAPTER_WORK_REF_LAB work;
    KVP_INSTANCE_ENTRY_LAB *pin;
    NDIS_HANDLE workitem;
    KVP_RX_BATCH_FRAME_LAB frames[KVP_DATA_V2_MAX_FRAMES];
};
struct _KVP_RX_BATCH_POOL_LAB {
    NDIS_SPIN_LOCK lock;
    NDIS_HANDLE miniport;
    ULONG64 counters[KVP_DATA_V2_COUNTERS];
    KVP_RX_BATCH_JOB_LAB jobs[KVP_RX_BATCH_POOL_JOBS];
};

KVP_RX_BATCH_POOL_LAB *KvpRxBatchPoolCreate(NDIS_HANDLE miniport, NDIS_HANDLE nblPool)
{
    KVP_RX_BATCH_POOL_LAB *pool;
    ULONG i, j;
    if (!miniport || !nblPool) return NULL;
    pool = (KVP_RX_BATCH_POOL_LAB *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*pool), KVP_BATCH_TAG);
    if (!pool) return NULL;
    NdisZeroMemory(pool, sizeof(*pool));
    NdisAllocateSpinLock(&pool->lock); pool->miniport = miniport;
    for (i=0; i<KVP_RX_BATCH_POOL_JOBS; ++i) {
        KVP_RX_BATCH_JOB_LAB *job=&pool->jobs[i]; job->pool=pool;
        for (j=0; j<KVP_DATA_V2_MAX_FRAMES; ++j) {
            KVP_RX_BATCH_FRAME_LAB *f=&job->frames[j];
            f->mdl=IoAllocateMdl(f->bytes, sizeof(f->bytes), FALSE, FALSE, NULL);
            if (!f->mdl) { KvpRxBatchPoolDestroy(pool); return NULL; }
            MmBuildMdlForNonPagedPool(f->mdl);
            f->nbl=NdisAllocateNetBufferAndNetBufferList(nblPool,0,0,f->mdl,0,sizeof(f->bytes));
            if (!f->nbl) { KvpRxBatchPoolDestroy(pool); return NULL; }
            f->nbl->SourceHandle=miniport;
        }
    }
    return pool;
}
VOID KvpRxBatchPoolDestroy(KVP_RX_BATCH_POOL_LAB *pool)
{
    ULONG i,j;
    if (!pool) return;
    for (i=0;i<KVP_RX_BATCH_POOL_JOBS;++i)
        for (j=0;j<KVP_DATA_V2_MAX_FRAMES;++j) {
            KVP_RX_BATCH_FRAME_LAB *f=&pool->jobs[i].frames[j];
            if (f->nbl) { NET_BUFFER_LIST_NEXT_NBL(f->nbl)=NULL; NdisFreeNetBufferList(f->nbl); }
            if (f->mdl) IoFreeMdl(f->mdl);
        }
    NdisFreeSpinLock(&pool->lock);
    NdisZeroMemory(pool,sizeof(*pool)); ExFreePoolWithTag(pool,KVP_BATCH_TAG);
}
VOID KvpRxBatchSnapshotCounters(KVP_RX_BATCH_POOL_LAB *pool, ULONG64 counters[KVP_DATA_V2_COUNTERS])
{
    ULONG i;
    if (!pool || !counters) return;
    NdisAcquireSpinLock(&pool->lock);
    for (i=20;i<=26;++i) counters[i]=pool->counters[i];
    counters[28]=pool->counters[28];
    NdisReleaseSpinLock(&pool->lock);
}

/* A separate PnP pin outlives WorkFinish: Halt may resume as soon as its work
 * count reaches zero. The pin protects the pool while the slot is returned.
 * PauseComplete can destroy the adapter, so no access follows it. */
static VOID KvpRxBatchFinish(KVP_RX_BATCH_JOB_LAB *job, ULONG indicated, ULONG discarded, ULONG64 elapsed)
{
    KVP_RX_BATCH_POOL_LAB *pool=job->pool;
    KVP_INSTANCE_ENTRY_LAB *pin=job->pin;
    KVP_ADAPTER_PAUSE_TICKET_LAB pause={0};
    ULONG i;
    if (job->workitem) { NdisFreeIoWorkItem(job->workitem); job->workitem=NULL; }
    if (job->effect.release_owner && KvpDriverTrialEffectRelease(&job->effect)!=NDIS_STATUS_SUCCESS) {
        /* Existing effect API retains an invalid token/pin on corruption. */
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
            "Kermaria VPN LAB_ONLY: RX batch effect release invariant failed; batch retained\n");
        return;
    }
    if (job->work.owner_address && KvpAdapterCandidateWorkFinish(&job->work,&pause)!=NDIS_STATUS_SUCCESS) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
            "Kermaria VPN LAB_ONLY: RX batch work finish invariant failed; batch retained\n");
        return;
    }
    for (i=0;i<job->count;++i) {
        KVP_RX_BATCH_FRAME_LAB *f=&job->frames[i];
        NET_BUFFER_LIST_NEXT_NBL(f->nbl)=NULL;
        NdisZeroMemory(f->bytes,sizeof(f->bytes)); f->length=0; f->selected=0;
    }
    job->pin=NULL; job->count=0;
    NdisAcquireSpinLock(&pool->lock);
    pool->counters[KvpV2RxIndicated]+=indicated;
    pool->counters[KvpV2RxDiscarded]+=discarded;
    if (indicated) { ++pool->counters[KvpV2RxBatchIndications]; pool->counters[KvpV2RxIndication100ns]+=elapsed; }
    --pool->counters[KvpV2RxPoolInUse]; job->state=0;
    NdisReleaseSpinLock(&pool->lock);
    if (pin) KvpInstanceRelease(pin);
    KvpAdapterCandidatePauseComplete(&pause);
}

NDIS_STATUS KvpRxBatchPrepareTrial(KVP_SESSION_STATE_LAB *session, KVP_INSTANCE_ENTRY_LAB *instance,
    const KvpDataV2FrameLab *frames, ULONG count, KVP_RX_BATCH_JOB_LAB **out)
{
    KVP_ADAPTER_DATA_VIEW_LAB view;
    KVP_RX_BATCH_POOL_LAB *pool;
    KVP_RX_BATCH_JOB_LAB *job=NULL;
    ULONG i;
    ULONG lengths[KVP_DATA_V2_MAX_FRAMES];
    const UCHAR *sources[KVP_DATA_V2_MAX_FRAMES];
    NDIS_STATUS status=NDIS_STATUS_NOT_ACCEPTED;
    if (!out) return NDIS_STATUS_INVALID_DATA;
    *out=NULL;
    if (!session || !instance || !frames || !count || count>KVP_DATA_V2_MAX_FRAMES || KeGetCurrentIrql()>DISPATCH_LEVEL)
        return NDIS_STATUS_INVALID_DATA;
    for (i=0;i<count;++i) {
        sources[i]=frames[i].bytes; lengths[i]=frames[i].length;
        status=KvpRxValidateAccessFrameLab(sources[i],lengths[i]);
        if (status!=NDIS_STATUS_SUCCESS) return status;
    }
    status=NDIS_STATUS_NOT_ACCEPTED;
    NdisZeroMemory(&view,sizeof(view));
    if (!KvpAdapterCandidateResolve(instance,&view) || !view.resources || !(pool=view.resources->rx_batch_pool)) return NDIS_STATUS_NOT_ACCEPTED;
    NdisAcquireSpinLock(&pool->lock);
    for (i=0;i<KVP_RX_BATCH_POOL_JOBS;++i) if (!pool->jobs[i].state) { job=&pool->jobs[i]; job->state=1; break; }
    if (!job) ++pool->counters[KvpV2RxPoolBusy];
    else {
        ++pool->counters[KvpV2RxPoolInUse];
        if (pool->counters[KvpV2RxPoolInUse]>pool->counters[KvpV2RxPoolHighWater])
            pool->counters[KvpV2RxPoolHighWater]=pool->counters[KvpV2RxPoolInUse];
    }
    NdisReleaseSpinLock(&pool->lock);
    if (!job) return NDIS_STATUS_RESOURCES;
    job->count=count;
    for (i=0;i<count;++i) {
        job->frames[i].length=lengths[i];
        NdisMoveMemory(job->frames[i].bytes,sources[i],lengths[i]);
        status=KvpRxValidateAccessFrameLab(job->frames[i].bytes,job->frames[i].length);
        if (status!=NDIS_STATUS_SUCCESS) goto failed;
    }
    status=NDIS_STATUS_NOT_ACCEPTED;
    if (!KvpDataCandidateEffectAcquireTrial(session,instance,KVP_LINK_EFFECT_RX_TRIAL,&job->effect)) goto failed;
    if (job->effect.resources!=view.resources || job->effect.miniport!=view.miniport) goto failed;
    job->pin=KvpInstanceAcquire(instance->candidate_registry,instance->luid,instance->generation);
    if (job->pin!=instance) { if (job->pin) KvpInstanceRelease(job->pin); job->pin=NULL; goto failed; }
    job->workitem=NdisAllocateIoWorkItem(view.miniport);
    if (!job->workitem) { status=NDIS_STATUS_RESOURCES; goto failed; }
    NdisAcquireSpinLock(&pool->lock); ++pool->counters[KvpV2RxWorkAllocations]; NdisReleaseSpinLock(&pool->lock);
    /* Last fallible step. In particular, never finish admitted work while the
     * control caller still owns its file/session/dispatch references: finishing
     * may produce PauseComplete and cause reentrant teardown. WorkAcquire
     * itself validates the exact instance, adapter, resource view and handle. */
    if (!KvpAdapterCandidateWorkAcquire(job->pin,&job->work)) goto failed;
    *out=job; return NDIS_STATUS_SUCCESS;
failed:
    KvpRxBatchFinish(job,0,0,0);
    return status;
}

NDIS_IO_WORKITEM_FUNCTION KvpRxBatchCallbackLab;
_Use_decl_annotations_
VOID KvpRxBatchCallbackLab(PVOID context, NDIS_HANDLE workitem)
{
    KVP_RX_BATCH_JOB_LAB *job=(KVP_RX_BATCH_JOB_LAB *)context;
    KVP_ADAPTER_RESOURCES *resources=job->work.resources;
    PNET_BUFFER_LIST head=NULL, tail=NULL;
    ULONG i, accepted=0, discarded=0, max_total=0;
    BOOLEAN oid_ok;
    UINT written=0, needed=0;
    ULONG64 before=0, after=0, qpc=0;
    NdisFreeIoWorkItem(workitem); job->workitem=NULL;
    oid_ok=(BOOLEAN)(KvpOidQuery(&resources->oid,OID_GEN_MAXIMUM_TOTAL_SIZE,&max_total,sizeof(max_total),&written,&needed)==NDIS_STATUS_SUCCESS && written==sizeof(max_total) && max_total);
    if (oid_ok) {
        for (i=0;i<job->count;++i) {
            KVP_RX_BATCH_FRAME_LAB *f=&job->frames[i];
            if (f->length<=max_total && KvpOidAcceptDestination(&resources->oid,f->bytes,job->pin->mac)) {
                PNET_BUFFER nb=NET_BUFFER_LIST_FIRST_NB(f->nbl);
                /* We own the NBL after a RESOURCES indication returns. Restore
                 * a consistent view of our single, preallocated MDL before
                 * each reuse, including offsets changed by an upper driver. */
                NET_BUFFER_FIRST_MDL(nb)=f->mdl;
                NET_BUFFER_DATA_OFFSET(nb)=0;
                NET_BUFFER_CURRENT_MDL(nb)=f->mdl;
                NET_BUFFER_CURRENT_MDL_OFFSET(nb)=0;
                NET_BUFFER_DATA_LENGTH(nb)=f->length;
                NET_BUFFER_LIST_NEXT_NBL(f->nbl)=NULL;
                if (tail) NET_BUFFER_LIST_NEXT_NBL(tail)=f->nbl; else head=f->nbl;
                tail=f->nbl; f->selected=1; ++accepted;
            } else { KvpOidRecordRxDiscard(&resources->oid); ++discarded; }
        }
    } else discarded=job->count;
    if (accepted && KvpDataCandidateEffectCurrentTrial(&job->effect)) {
        before=KeQueryInterruptTimePrecise(&qpc);
        NdisMIndicateReceiveNetBufferLists(job->work.miniport,head,NDIS_DEFAULT_PORT_NUMBER,accepted,NDIS_RECEIVE_FLAGS_RESOURCES);
        after=KeQueryInterruptTimePrecise(&qpc);
        for (i=0;i<job->count;++i) {
            KVP_RX_BATCH_FRAME_LAB *f=&job->frames[i];
            if (f->selected) KvpOidRecordRxSuccess(&resources->oid,f->bytes,f->length);
        }
    } else {
        discarded+=accepted; accepted=0;
        for (i=0;i<job->count;++i)
            if (!oid_ok || job->frames[i].selected)
                KvpOidRecordRxDiscard(&resources->oid);
    }
    KvpRxBatchFinish(job,accepted,discarded,after>=before ? after-before : 0);
}
VOID KvpRxBatchSubmit(KVP_RX_BATCH_JOB_LAB *job)
{
    NdisQueueIoWorkItem(job->workitem,KvpRxBatchCallbackLab,job);
    /* The callback may already have freed or recycled the job. */
}
VOID KvpRxBatchDiscard(KVP_RX_BATCH_JOB_LAB *job)
{
    if (job) KvpRxBatchFinish(job,0,job->count,0);
}
