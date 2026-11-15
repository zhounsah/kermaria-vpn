/* LAB_ONLY: synchronous preflight; successful RX transfers a private job. */
static ULONG64 KvpV2Time(VOID) { ULONG64 qpc=0; return KeQueryInterruptTimePrecise(&qpc); }
static VOID KvpV2Store32(UCHAR *p, ULONG n)
{ p[0]=(UCHAR)n; p[1]=(UCHAR)(n>>8); p[2]=(UCHAR)(n>>16); p[3]=(UCHAR)(n>>24); }
static VOID KvpV2Store64(UCHAR *p, ULONG64 n)
{ ULONG i; for(i=0;i<8;i++) p[i]=(UCHAR)(n>>(8*i)); }
static VOID KvpControlV2Record(KVP_CONTROL_FILE_LAB *f, ULONG code, NTSTATUS status,
    ULONG_PTR information, ULONG input_size, ULONG64 start)
{
    ULONG idx=KVP_DATA_V2_COUNTERS; ULONG64 now=KvpV2Time();
    NdisAcquireSpinLock(&g_control->file_lock);
    if(code==KVP_IOCTL_TX_PULL_LAB) idx=KvpV2TxSingleCalls;
    else if(code==KVP_IOCTL_RX_PUSH_LAB) idx=KvpV2RxSingleCalls;
    else if(code==KVP_IOCTL_DATA_V2_TX) idx=KvpV2TxBatchCalls;
    else if(code==KVP_IOCTL_DATA_V2_RX) idx=KvpV2RxBatchCalls;
    else if(code==KVP_IOCTL_DATA_V2_NOTIFY) idx=KvpV2NotifyCalls;
    else if(code==KVP_IOCTL_DATA_V2_STATS) idx=KvpV2StatsCalls;
    if(idx<KVP_DATA_V2_COUNTERS) ++f->v2_counters[idx];
    if(now>=start) f->v2_counters[KvpV2Io100ns]+=now-start;
    if(status==STATUS_ACCESS_DENIED) ++f->v2_counters[KvpV2AccessDenied];
    else if(status==STATUS_INVALID_PARAMETER) ++f->v2_counters[KvpV2InvalidFrame];
    if(status==STATUS_DEVICE_BUSY && code==KVP_IOCTL_DATA_V2_RX) ++f->v2_counters[KvpV2RxBusy];
    if(status==STATUS_SUCCESS && code==KVP_IOCTL_TX_PULL_LAB) {
        if(information) { ++f->v2_counters[KvpV2TxFrames]; f->v2_counters[KvpV2TxBytes]+=information; }
        else ++f->v2_counters[KvpV2TxEmpty];
    }
    if(status==STATUS_SUCCESS && code==KVP_IOCTL_RX_PUSH_LAB && input_size>=KVP_IPC_HEADER_SIZE) {
        ++f->v2_counters[KvpV2RxFrames]; f->v2_counters[KvpV2RxBytes]+=input_size-KVP_IPC_HEADER_SIZE;
    }
    NdisReleaseSpinLock(&g_control->file_lock);
}
static NTSTATUS KvpControlDataV2(KVP_CONTROL_FILE_LAB *file, PIRP irp, ULONG code,
    ULONG in_size, ULONG out_size, KVP_TRIAL_EFFECT_LAB **deferred_tx, KVP_RX_BATCH_JOB_LAB **deferred_job)
{
    UCHAR *buf=(UCHAR *)irp->AssociatedIrp.SystemBuffer;
    KVP_SESSION_RESERVATION_LAB reservation={0}, published={0};
    KVP_SESSION_SNAPSHOT_LAB snapshot; KvpIpcBindingLab binding; KvpDataV2RequestLab request;
    KVP_ADAPTER_DATA_VIEW_LAB view={0}; NTSTATUS status=STATUS_ACCESS_DENIED;
    ULONG expected=0, frame_count=0, body_bytes=0, features=KVP_DATA_V2_FEATURES; int held=0, published_held=0;
    ULONG64 start=KvpV2Time();
    if(code==KVP_IOCTL_DATA_V2_CAPS) {
        if(!buf || in_size!=8 || out_size!=KVP_DATA_V2_CAPS_SIZE ||
            buf[0]!='K'||buf[1]!='D'||buf[2]!='C'||buf[3]!='2'||buf[4]!=2||buf[5]||buf[6]!=8||buf[7]) return STATUS_INVALID_PARAMETER;
        NdisZeroMemory(buf,KVP_DATA_V2_CAPS_SIZE); buf[0]='K';buf[1]='D';buf[2]='C';buf[3]='2';buf[4]=2;buf[6]=KVP_DATA_V2_CAPS_SIZE;
        KvpV2Store32(buf+8,KVP_DATA_V2_FEATURES); KvpV2Store32(buf+12,KVP_DATA_V2_MAX_FRAMES);
        KvpV2Store32(buf+16,KVP_DATA_V2_MAX_FRAME); KvpV2Store32(buf+20,KVP_DATA_V2_MAX_REPLY);
        KvpV2Store32(buf+24,KVP_NDIS_QUEUE_CAPACITY); irp->IoStatus.Information=KVP_DATA_V2_CAPS_SIZE; return STATUS_SUCCESS;
    }
    if(code==KVP_IOCTL_DATA_V2_TX) { expected=KVP_DATA_V2_TX; if(!(features & KVP_DATA_V2_TX_FEATURE)) return STATUS_INVALID_DEVICE_REQUEST; }
    else if(code==KVP_IOCTL_DATA_V2_RX) { expected=KVP_DATA_V2_RX; if(!(features & KVP_DATA_V2_RX_FEATURE)) return STATUS_INVALID_DEVICE_REQUEST; }
    else if(code==KVP_IOCTL_DATA_V2_NOTIFY) { expected=KVP_DATA_V2_NOTIFY; if(!(features & KVP_DATA_V2_EVENT_FEATURE)) return STATUS_INVALID_DEVICE_REQUEST; }
    else if(code==KVP_IOCTL_DATA_V2_STATS) { expected=KVP_DATA_V2_STATS; if(!(features & KVP_DATA_V2_STATS_FEATURE)) return STATUS_INVALID_DEVICE_REQUEST; }
    else return STATUS_INVALID_DEVICE_REQUEST;
    if((expected==KVP_DATA_V2_TX || expected==KVP_DATA_V2_RX) && !KvpControlDataArmedTrial(file)) goto done;
    NdisAcquireSpinLock(&g_control->file_lock);
    held=file->has_session && file->candidate_data_ready && !file->recovery_in_progress && !file->recovery_closing;
    NdisReleaseSpinLock(&g_control->file_lock);
    if(!held) goto done;
    held=0;
    if(KvpSessionStateReserve(&file->session,&reservation)!=NDIS_STATUS_SUCCESS) goto done;
    held=1;
    if(KvpSessionLeaseInspect(&file->session.lease,&snapshot)!=NDIS_STATUS_SUCCESS ||
       !reservation.instance->has_identity || reservation.instance->luid!=snapshot.luid ||
       reservation.instance->generation!=snapshot.instance_generation ||
       RtlCompareMemory(reservation.instance->instance_id,snapshot.instance_id,16)!=16 ||
       RtlCompareMemory(reservation.instance->mac,snapshot.mac,6)!=6) goto done;
    NdisMoveMemory(binding.instance,snapshot.instance_id,16); NdisMoveMemory(binding.organization,snapshot.organization,16);
    binding.generation=snapshot.instance_generation;
    if(!buf || !KvpDataV2ParseLab(buf,in_size,&binding,&request) || request.operation!=expected ||
       (expected==KVP_DATA_V2_NOTIFY && out_size!=0) ||
       (expected==KVP_DATA_V2_TX && (out_size<KVP_DATA_V2_REPLY_SIZE || out_size>KVP_DATA_V2_MAX_REPLY)) ||
       (expected==KVP_DATA_V2_RX && out_size!=KVP_DATA_V2_REPLY_SIZE) ||
       (expected==KVP_DATA_V2_STATS && out_size!=KVP_DATA_V2_STATS_SIZE)) { status=STATUS_INVALID_PARAMETER; goto done; }
    /* TX/RX keep the first session/PnP reservation. Typed effect acquisition
     * revalidates publication, exact owner, binding, claim and lease with its
     * own pin. RX Prepare also resolves and verifies its exact resource view.
     * TX retains Resolve: it additionally checks the adapter MAC, instance ID
     * and miniport handle, which the typed effect bridge does not compare. */
    if(expected==KVP_DATA_V2_STATS || expected==KVP_DATA_V2_NOTIFY) {
        published_held=KvpDataCandidateTxAcquire(reservation.instance,&published);
        if(!published_held || published.instance!=reservation.instance || published.session!=&file->session ||
           !KvpAdapterCandidateResolve(reservation.instance,&view) || !view.resources || !view.resources->tx) goto done;
    } else if(expected==KVP_DATA_V2_TX &&
              (!KvpAdapterCandidateResolve(reservation.instance,&view) || !view.resources || !view.resources->tx)) goto done;
    if(expected==KVP_DATA_V2_NOTIFY) {
        PVOID event=NULL; KVP_FILE_BINDING_LAB *f=&file->binding;
        KVP_INSTANCE_REGISTRY_LAB *registry=f->registry; KVP_INSTANCE_ENTRY_LAB *entry=reservation.instance;
        if(request.event_handle) { status=(NTSTATUS)KvpEventReferenceLab(request.event_handle,&event); if(status!=STATUS_SUCCESS) goto done; }
        status=STATUS_ACCESS_DENIED;
        /* Publication and notification replacement share the revocation lock. */
        NdisAcquireSpinLock(&f->lock); NdisAcquireSpinLock(&registry->lock); NdisAcquireSpinLock(&file->session.lock);
        if(!f->closed && f->bound && entry->published && entry->candidate_session==&file->session &&
           entry->candidate_owner==&file->session && entry->candidate_registry==registry &&
           entry->claimant==f->candidate_claimant && entry->candidate_claim_generation==f->candidate_claim_generation &&
           file->session.phase==KVP_SESSION_ACTIVE && file->session.lease.file==f &&
           KvpSessionLeaseCurrentForData(&file->session.lease,entry)) {
            if(!event) { KvpNdisQueueClearNotification(view.resources->tx,f); status=STATUS_SUCCESS; }
            else if(KvpNdisQueueSetNotification(view.resources->tx,event,f,f->candidate_claim_generation)) { event=NULL; status=STATUS_SUCCESS; }
        }
        NdisReleaseSpinLock(&file->session.lock); NdisReleaseSpinLock(&registry->lock); NdisReleaseSpinLock(&f->lock);
        if(event) KvpEventReleaseLab(event);
    } else if(expected==KVP_DATA_V2_STATS) {
        ULONG64 counters[32], q[32]; ULONG i;
        NdisAcquireSpinLock(&g_control->file_lock); NdisMoveMemory(counters,file->v2_counters,sizeof(counters)); NdisReleaseSpinLock(&g_control->file_lock);
        {
            KVP_FILE_BINDING_LAB *f=&file->binding;
            KVP_INSTANCE_REGISTRY_LAB *registry=f->registry;
            KVP_INSTANCE_ENTRY_LAB *entry=reservation.instance; int current=0;
            NdisAcquireSpinLock(&f->lock); NdisAcquireSpinLock(&registry->lock); NdisAcquireSpinLock(&file->session.lock);
            if(!f->closed && f->bound && entry->published && entry->candidate_session==&file->session &&
               entry->candidate_owner==&file->session && entry->candidate_registry==registry &&
               entry->claimant==f->candidate_claimant && entry->candidate_claim_generation==f->candidate_claim_generation &&
               file->session.phase==KVP_SESSION_ACTIVE && file->session.lease.file==f &&
               KvpSessionLeaseCurrentForData(&file->session.lease,entry)) {
                QueueStatsSnapshot(view.resources->tx,q);
                if(view.resources->rx_batch_pool) KvpRxBatchSnapshotCounters(view.resources->rx_batch_pool,counters);
                /* OID totals include the legacy and batch indication paths. */
                NdisAcquireSpinLock(&view.resources->oid.lock);
                counters[KvpV2RxIndicated]=view.resources->oid.rx_ok;
                counters[KvpV2RxDiscarded]=view.resources->oid.statistics.ifInDiscards;
                NdisReleaseSpinLock(&view.resources->oid.lock);
                current=1;
            }
            NdisReleaseSpinLock(&file->session.lock); NdisReleaseSpinLock(&registry->lock); NdisReleaseSpinLock(&f->lock);
            if(!current) goto done;
        }
        for(i=15;i<=19;i++) counters[i]=q[i];
        for(i=27;i<=31;i++) if(i!=28) counters[i]=q[i];
        NdisZeroMemory(buf,KVP_DATA_V2_STATS_SIZE); buf[0]='K';buf[1]='V';buf[2]='S';buf[3]='2';buf[4]=2;
        buf[6]=(UCHAR)(KVP_DATA_V2_STATS_SIZE & 0xffu);buf[7]=(UCHAR)(KVP_DATA_V2_STATS_SIZE>>8);
        KvpV2Store64(buf+8,snapshot.instance_generation); for(i=0;i<32;i++) KvpV2Store64(buf+16+8*i,counters[i]);
        irp->IoStatus.Information=KVP_DATA_V2_STATS_SIZE; status=STATUS_SUCCESS;
    } else if(expected==KVP_DATA_V2_TX) {
        KVP_TRIAL_EFFECT_LAB *effect=(KVP_TRIAL_EFFECT_LAB *)ExAllocatePool2(POOL_FLAG_NON_PAGED,sizeof(*effect),KVP_TRIAL_EFFECT_TAG);
        if(!effect) status=STATUS_INSUFFICIENT_RESOURCES;
        else { NdisZeroMemory(effect,sizeof(*effect));
            if(!KvpDataCandidateEffectAcquireTrial(&file->session,reservation.instance,KVP_LINK_EFFECT_TX_TRIAL,effect)) ExFreePoolWithTag(effect,KVP_TRIAL_EFFECT_TAG);
            else { KVP_QUEUE_POP_RESULT_LAB result; *deferred_tx=effect;
                if(KvpDataCandidateEffectCurrentTrial(effect)) {
                    result=KvpNdisQueueTryPopBatchTrial(effect->resources->tx,buf+KVP_DATA_V2_REPLY_SIZE,
                        out_size-KVP_DATA_V2_REPLY_SIZE,request.count,&frame_count,&body_bytes,&effect->tuple,effect->number);
                    if(result==KVP_QUEUE_POP_FRAME || result==KVP_QUEUE_POP_EMPTY) {
                        KvpDataV2WriteReplyLab(buf,expected,frame_count,body_bytes); irp->IoStatus.Information=KVP_DATA_V2_REPLY_SIZE+body_bytes; status=STATUS_SUCCESS;
                    } else if(result==KVP_QUEUE_POP_SHORT) status=STATUS_BUFFER_TOO_SMALL;
                }
            }
        }
    } else {
        NDIS_STATUS r=KvpRxBatchPrepareTrial(&file->session,reservation.instance,request.frames,request.count,deferred_job);
        if(r==NDIS_STATUS_SUCCESS) { frame_count=request.count; body_bytes=request.body_bytes;
            KvpDataV2WriteReplyLab(buf,expected,frame_count,0); irp->IoStatus.Information=KVP_DATA_V2_REPLY_SIZE; status=STATUS_SUCCESS;
        } else if(r==NDIS_STATUS_RESOURCES) status=STATUS_DEVICE_BUSY;
        else if(r==NDIS_STATUS_NOT_ACCEPTED) status=STATUS_ACCESS_DENIED;
        else status=STATUS_INVALID_PARAMETER;
    }
    if(status==STATUS_SUCCESS && (expected==KVP_DATA_V2_TX || expected==KVP_DATA_V2_RX)) {
        NdisAcquireSpinLock(&g_control->file_lock);
        if(expected==KVP_DATA_V2_TX) { file->v2_counters[KvpV2TxFrames]+=frame_count; file->v2_counters[KvpV2TxBytes]+=body_bytes-4u*frame_count; if(!frame_count) ++file->v2_counters[KvpV2TxEmpty]; }
        else { file->v2_counters[KvpV2RxFrames]+=frame_count; file->v2_counters[KvpV2RxBytes]+=body_bytes-4u*frame_count; }
        NdisReleaseSpinLock(&g_control->file_lock);
    }
done:
    if(published_held) KvpDataCandidateTxRelease(&published);
    if(held) KvpSessionStateRelease(&reservation);
    KvpControlV2Record(file,code,status,irp->IoStatus.Information,in_size,start);
    return status;
}
