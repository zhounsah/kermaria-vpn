/* LAB_ONLY: counterfactual private producer probes. The checked-in gates are
 * closed; temporary extracted copies + injected owner test reference lifetime
 * only. No Windows/NDIS scheduling, KVL1 ACK or tunnel proof is claimed. */
#include "ndis_send_lab.h"
#define main EarlierTupleFixtureMain
#include "link_owner_tuple_test.c"
#undef main
#include "effect_native_probe.inc"
static void KvpTestTxAfterAcquire(void) __attribute__((unused));
#include "effect_control_probe.inc"

int kvp_test_alloc_fail_after=-1;
static DEVICE_OBJECT device;
static KVP_CONTROL_DEVICE_LAB control;
static FILE_OBJECT handle;
static PDRIVER_DISPATCH *dispatch;
static NDIS_IO_WORKITEM_FUNCTION *pending_callback;
static PVOID pending_context;
static NDIS_HANDLE pending_workitem;
static NDIS_IO_WORKITEM_FUNCTION *second_callback;
static PVOID second_context;
static NDIS_HANDLE second_workitem;
static int close_on_send,close_on_irp,close_on_receive,fail_after_irp;
static int fail_workitem;
static int public_closed;
static int send_completions,receive_calls,receive_nbl_live,receive_depth,halt_dependency_seen;
static ULONG last_info;
static int frame_marker,expected_marker;
static int final_current,cleanup_sealed;
static atomic_int cleanup_started;
static pthread_mutex_t tx_hook_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t tx_hook_cond=PTHREAD_COND_INITIALIZER;
static int tx_hook_enabled,tx_hook_entered,tx_hook_continue;
static NTSTATUS tx_thread_status;

static void KvpTestTxAfterAcquire(void)
{
    pthread_mutex_lock(&tx_hook_lock);
    if(tx_hook_enabled) {
        tx_hook_entered=1; pthread_cond_broadcast(&tx_hook_cond);
        while(!tx_hook_continue) pthread_cond_wait(&tx_hook_cond,&tx_hook_lock);
    }
    pthread_mutex_unlock(&tx_hook_lock);
}

static NTSTATUS issue_control(int major,ULONG code,UCHAR *buffer,ULONG input,ULONG output)
{
    IRP irp={0};
    irp.RequestorMode=1; irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=&handle;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=input;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength=output;
    irp.AssociatedIrp.SystemBuffer=buffer;
    return dispatch[major](&device,&irp);
}
static void close_control(void)
{
    if(handle.FsContext) {
        assert(issue_control(IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
        assert(issue_control(IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    }
}
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { return (BOOLEAN)(irp->RequestorMode==1); }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE h,NDIS_DEVICE_OBJECT_ATTRIBUTES *a,PDEVICE_OBJECT *out,NDIS_HANDLE *r)
{ assert(h && a); dispatch=a->MajorFunctions; *out=&device; *r=&device; return NDIS_STATUS_SUCCESS; }
void NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
void KvpTestComplete(PIRP irp)
{
    assert(!irp->complete); ++irp->complete;
    if(irp->stack.MajorFunction==IRP_MJ_DEVICE_CONTROL) {
        ULONG code=irp->stack.Parameters.DeviceIoControl.IoControlCode;
        last_info=(ULONG)irp->IoStatus.Information;
        if((code==KVP_IOCTL_TX_PULL_LAB || code==KVP_IOCTL_RX_PUSH_LAB) && irp->IoStatus.Status==STATUS_SUCCESS) {
            KVP_CONTROL_FILE_LAB *cf=handle.FsContext;
            assert(cf && !cf->session.operations.users && !cf->binding.operations.users && !cf->dispatches.users);
            assert(code==KVP_IOCTL_TX_PULL_LAB ? adapter.trial_link_owner.tx_effects==1 : adapter.trial_link_owner.rx_effects>=1);
            if(close_on_irp) { close_on_irp=0; close_control(); }
            if(fail_after_irp) { fail_after_irp=0; kvp_test_alloc_fail_after=0; }
        }
    }
}
void NdisMSendNetBufferListsComplete(NDIS_HANDLE h,PNET_BUFFER_LIST list,ULONG flags)
{
    assert(h==&adapter && !flags && list);
    if(public_closed) assert(list->status==NDIS_STATUS_PAUSED && !adapter.trial_link_owner.tx_effects);
    else assert(list->status==NDIS_STATUS_SUCCESS && adapter.trial_link_owner.tx_effects==1);
    assert(adapter.sends_active==1);
    /* If a destructive Halt were synchronously entered here, its current
     * wait would include this stack's count/pin. Do NOT invent such a Halt. */
    if(!public_closed) { assert(adapter.instance_entry.users.users>0); halt_dependency_seen=1; }
    if(close_on_send) { close_on_send=0; close_control(); }
    while(list) {
        PNET_BUFFER_LIST next=list->next;
        free(list->first->data); free(list->first); free(list); list=next;
    }
    ++send_completions; /* ownership returned; ASan catches any later NBL read */
}
void NdisMPauseComplete(NDIS_HANDLE h) { (void)h; assert(!"no NDIS Pause proof in this fixture"); }
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE h)
{ assert(h==&adapter); if(fail_workitem) { fail_workitem=0; return NULL; } return malloc(1); }
void NdisFreeIoWorkItem(NDIS_HANDLE h) { free(h); }
void NdisQueueIoWorkItem(NDIS_HANDLE h,NDIS_IO_WORKITEM_FUNCTION *fn,PVOID context)
{
    if(!pending_workitem) { pending_workitem=h; pending_callback=fn; pending_context=context; }
    else { assert(!second_workitem); second_workitem=h; second_callback=fn; second_context=context; }
}
PMDL IoAllocateMdl(void *bytes,ULONG length,int secondary,int charge,void *irp)
{
    PMDL mdl=malloc(sizeof(*mdl)); assert(!secondary && !charge && !irp);
    if(mdl) { mdl->bytes=bytes; mdl->length=length; } return mdl;
}
void IoFreeMdl(PMDL mdl) { free(mdl); }
void MmBuildMdlForNonPagedPool(PMDL mdl) { assert(mdl); }
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE pool,int context,int backfill,PMDL mdl,ULONG offset,ULONG length)
{
    PNET_BUFFER_LIST nbl=calloc(1,sizeof(*nbl));
    assert(pool==&adapter && !context && !backfill && !offset && mdl && mdl->length==length);
    assert(nbl); nbl->first=calloc(1,sizeof(*nbl->first)); assert(nbl->first);
    nbl->first->data=mdl->bytes; nbl->first->length=length; ++receive_nbl_live; return nbl;
}
void NdisFreeNetBufferList(PNET_BUFFER_LIST nbl)
{
    assert(!receive_depth && receive_nbl_live==1 && adapter.trial_link_owner.rx_effects>=1);
    --receive_nbl_live; free(nbl->first); free(nbl);
}
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE h,PNET_BUFFER_LIST list,int port,ULONG count,ULONG flags)
{
    assert(h==&adapter && list && list->SourceHandle==h && !port && count==1);
    assert(flags==NDIS_RECEIVE_FLAGS_RESOURCES && receive_nbl_live==1 && adapter.trial_link_owner.rx_effects>=1);
    ++receive_depth; ++receive_calls;
    assert(list->first->length==60 && list->first->data[0]==2);
    if(expected_marker) assert(list->first->data[14]==expected_marker);
    if(close_on_receive) { close_on_receive=0; close_control(); }
    assert(receive_nbl_live==1 && adapter.trial_link_owner.rx_effects>=1);
    --receive_depth; /* ownership returns only here; no MiniportReturn follows */
}
static void put64(UCHAR *p,ULONG64 value) { unsigned i; for(i=0;i<8;++i) p[i]=(UCHAR)(value>>(8*i)); }
static void open_control(void)
{
    UCHAR b[88]={0};
    assert(issue_control(IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
    memcpy(b,"KVB1",4); b[4]=1; put64(b+8,42); put64(b+16,adapter.instance_entry.generation);
    assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KVA1",4); b[4]=1; put64(b+8,42); put64(b+16,adapter.instance_entry.generation);
    b[24]=1; b[40]=2; b[45]=1; b[48]=2; b[64]=3; put64(b+80,KVP_LEASE_MIN_TICKS);
    assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,b,88,16)==STATUS_SUCCESS);
    {
        KVP_CONTROL_FILE_LAB *cf=handle.FsContext;
        KVP_SESSION_RESERVATION_LAB r={0};
        ULONG64 checked=0;
        assert(KvpFileBindingBeginControl(&cf->binding));
        assert(KvpDataCandidateTxAcquire(&adapter.instance_entry,&r));
        assert(KvpDataCandidatePrepareReadinessTrial(&cf->session,&adapter.instance_entry,42,
            adapter.instance_entry.generation,adapter.instance_entry.candidate_epoch,nonce,kvp3,7,&number,&checked));
        deadline=checked;
        KvpDataCandidateTxRelease(&r); KvpFileBindingEndControl(&cf->binding);
    }
    /* Private owner injection solely to reach effect code; this fixture does
     * not establish KPR1/KPH1 or run the service and cannot prove admission. */
    if (!public_closed) {
        NdisAcquireSpinLock(&adapter.trial_link_owner.lock);
        adapter.trial_link_owner.active=1;
        adapter.trial_link_owner.pump_tx_deadline=deadline;
        adapter.trial_link_owner.pump_rx_deadline=deadline;
        NdisReleaseSpinLock(&adapter.trial_link_owner.lock);
    }
}
static void initialize(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1};
    ULONG filter=NDIS_PACKET_TYPE_DIRECTED,read=0,needed=0;
    NdisAllocateSpinLock(&adapter.send_lock); adapter.miniport_handle=&adapter;
    memcpy(adapter.instance_id,id,16); memcpy(adapter.current_mac,mac,6);
    adapter.resources.initialized=1; adapter.resources.rx_nbl_pool=&adapter;
    adapter.resources.tx=KvpNdisQueueCreate(); assert(adapter.resources.tx);
    KvpOidStateInitialize(&adapter.resources.oid);
    assert(KvpOidConfigureIdentity(&adapter.resources.oid,mac,1500)==NDIS_STATUS_SUCCESS);
    assert(KvpOidSet(&adapter.resources.oid,OID_GEN_CURRENT_PACKET_FILTER,&filter,sizeof(filter),&read,&needed)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&adapter.instance_entry);
    assert(KvpLinkOwnerTrialInitialize(&adapter.trial_link_owner,&adapter)==NDIS_STATUS_SUCCESS);
    adapter.trial_link_initialized=1;
    KvpLinkOwnerTrialSetLeaseObserver(&adapter.trial_link_owner,KvpDriverTrialLeasePoll,&adapter);
    assert(KvpLinkOwnerTrialResume(&adapter.trial_link_owner));
    assert(KvpInstancePublishWithIdentity(&registry,&adapter.instance_entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&adapter.instance_entry)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&adapter,&control,&registry)==NDIS_STATUS_SUCCESS);
    open_control();
}
static void finish_control(void)
{
    kvp_test_alloc_fail_after=-1; close_control();
    assert(!pending_workitem && !second_workitem && !adapter.sends_active && !receive_nbl_live);
    assert(!adapter.trial_link_owner.tx_effects && !adapter.trial_link_owner.rx_effects);
    assert(!adapter.instance_entry.users.users);
    assert(KvpInstanceWithdrawAndDrain(&registry,&adapter.instance_entry)==NDIS_STATUS_SUCCESS);
    KvpLinkOwnerTrialDestroy(&adapter.trial_link_owner);
    KvpNdisQueueDestroy(adapter.resources.tx); KvpOidStateDestroy(&adapter.resources.oid);
    NdisFreeSpinLock(&adapter.send_lock); KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
}
static void native_copy(void)
{
    PNET_BUFFER_LIST nbl=calloc(1,sizeof(*nbl)); assert(nbl);
    nbl->first=calloc(1,sizeof(*nbl->first)); assert(nbl->first);
    nbl->first->data=calloc(1,60); assert(nbl->first->data); nbl->first->data[0]=2; nbl->first->data[5]=1;
    nbl->first->length=60;
    KvpSendEffectProbe(&adapter,nbl,0,0);
    assert(!adapter.trial_link_owner.tx_effects && !adapter.sends_active);
}
static NTSTATUS data_request(int rx)
{
    UCHAR b[128]={0};
    memcpy(b,"KVK1",4); b[4]=1; b[5]=(UCHAR)(rx ? 2 : 1); b[8]=1; b[24]=2;
    put64(b+40,adapter.instance_entry.generation);
    if(rx) { b[48]=60; b[56]=2; b[61]=1; b[70]=(UCHAR)frame_marker; }
    return issue_control(IRP_MJ_DEVICE_CONTROL,rx ? KVP_IOCTL_RX_PUSH_LAB : KVP_IOCTL_TX_PULL_LAB,
        b,rx ? 116 : 56,rx ? 0 : 128);
}
static void renew_control(void)
{
    UCHAR b[40]={0};
    memcpy(b,"KVR1",4); b[4]=1; b[8]=3;
    put64(b+24,deadline); put64(b+32,KVP_LEASE_MIN_TICKS);
    atomic_store(&ticks,200);
    assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,b,40,16)==STATUS_SUCCESS);
}
static void *tx_request_thread(void *unused)
{ (void)unused; tx_thread_status=data_request(0); return NULL; }
static void run_worker(void)
{
    NDIS_HANDLE item=pending_workitem; PVOID context=pending_context;
    NDIS_IO_WORKITEM_FUNCTION *fn=pending_callback;
    assert(item && fn); pending_workitem=NULL; pending_context=NULL; pending_callback=NULL;
    fn(context,item);
}
static void *release_fx(void *p)
{
    NDIS_STATUS s=KvpDriverTrialEffectRelease(p);
    assert(s==NDIS_STATUS_SUCCESS || s==NDIS_STATUS_INVALID_DATA);
    if(s==NDIS_STATUS_SUCCESS) atomic_fetch_add(&release_success,1);
    return NULL;
}
static void *current_late(void *p)
{
    hold_renewal_clock=2; /* CurrentForData then final owner clock */
    final_current=KvpDataCandidateEffectCurrentTrial(p); return NULL;
}
static void *close_while_current(void *p)
{
    KVP_CONTROL_FILE_LAB *cf=handle.FsContext; (void)p;
    atomic_store(&cleanup_started,1);
    assert(issue_control(IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    cleanup_sealed=cf->session.phase==KVP_SESSION_REVOKED && cf->session.lease.sealed;
    assert(issue_control(IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    return NULL;
}
int main(int argc,char **argv)
{
    assert(argc==2); public_closed=!strcmp(argv[1],"closed"); initialize();
    if(public_closed) {
        UCHAR b[80]={0};
        native_copy();
        assert(data_request(0)==STATUS_ACCESS_DENIED && !last_info);
        assert(data_request(1)==STATUS_ACCESS_DENIED && !last_info);
        memcpy(b,"KVL1",4); b[4]=1; put64(b+8,42); put64(b+16,adapter.instance_entry.generation);
        put64(b+24,adapter.instance_entry.candidate_epoch); b[32]=3; b[48]=4; b[64]=7;
        assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80)==STATUS_ACCESS_DENIED && !last_info);
        assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,0)==STATUS_INVALID_PARAMETER && !last_info);
        assert(!adapter.resources.tx->count && !pending_workitem && !adapter.trial_link_owner.tx_effects && !adapter.trial_link_owner.rx_effects);
    } else if(!strcmp(argv[1],"tx")) {
        close_on_send=1; native_copy();
        assert(!handle.FsContext && send_completions==1 && halt_dependency_seen && !adapter.resources.tx->count);
    } else if(!strcmp(argv[1],"txpull")) {
        ULONG64 epoch;
        ULONG64 old_number;
        KVP_NDIS_SLOT old_copy;
        native_copy(); assert(adapter.resources.tx->count==1);
        old_copy=adapter.resources.tx->slots[adapter.resources.tx->head]; old_number=number;
        close_control(); assert(!adapter.resources.tx->count); /* real cleanup purge */
        open_control(); assert(number>old_number); /* actual new claim and preparation */
        /* Deliberately restore a stale copy to test defense after a real
         * claim transition, including dangling opaque identity values. */
        NdisAcquireSpinLock(&adapter.resources.tx->lock);
        adapter.resources.tx->head=0; adapter.resources.tx->slots[0]=old_copy; adapter.resources.tx->count=1;
        NdisReleaseSpinLock(&adapter.resources.tx->lock);
        epoch=adapter.resources.tx->epoch;
        assert(data_request(0)==STATUS_ACCESS_DENIED && !last_info && !adapter.resources.tx->count);
        assert(adapter.resources.tx->epoch==epoch+1 && !adapter.trial_link_owner.tx_effects);
        native_copy(); close_on_irp=1;
        assert(data_request(0)==STATUS_SUCCESS && !handle.FsContext && !adapter.trial_link_owner.tx_effects);
    } else if(!strcmp(argv[1],"renew-tx-queued")) {
        NTSTATUS result; KVP_CONTROL_FILE_LAB *cf=handle.FsContext;
        native_copy(); assert(adapter.resources.tx->count==1);
        renew_control();
        result=data_request(0);
        printf("TX_PULL queued status_windows=0x%08X (stub mapped) old_remaining_100ns=%llu new_remaining_100ns=%llu generation=%llu admission=%llu\n",
            result==STATUS_ACCESS_DENIED ? 0xC0000022u : (unsigned)result,
            (unsigned long long)(deadline-atomic_load(&ticks)),
            (unsigned long long)(cf->session.lease.session.deadline-atomic_load(&ticks)),
            (unsigned long long)adapter.instance_entry.generation,(unsigned long long)number);
        fflush(stdout);
        assert(result==STATUS_SUCCESS && last_info==60 && !adapter.resources.tx->count);
    } else if(!strcmp(argv[1],"renew-flow-12")) {
        KVP_CONTROL_FILE_LAB *cf=handle.FsContext; ULONG64 initial_number=number;
        ULONG64 generation=adapter.instance_entry.generation; unsigned cycle;
        for(cycle=1;cycle<=12;++cycle) {
            UCHAR b[40]={0}; NTSTATUS result; ULONG64 old=deadline, now;
            native_copy(); assert(adapter.resources.tx->count==1);
            assert(data_request(1)==STATUS_SUCCESS && pending_workitem);
            now=atomic_fetch_add(&ticks,100)+100;
            memcpy(b,"KVR1",4); b[4]=1; b[8]=3;
            put64(b+24,old); put64(b+32,KVP_LEASE_MIN_TICKS);
            assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,b,40,16)==STATUS_SUCCESS);
            deadline=cf->session.lease.session.deadline;
            assert(deadline>old && handle.FsContext==cf && number==initial_number &&
                   adapter.instance_entry.generation==generation && cf->session.trial_preparation_number==number);
            assert(KvpLinkOwnerTrialPumpHeartbeat(&adapter.trial_link_owner,&cf->binding,&cf->session,
                generation,adapter.instance_entry.candidate_epoch,nonce,1,deadline));
            assert(KvpLinkOwnerTrialPumpHeartbeat(&adapter.trial_link_owner,&cf->binding,&cf->session,
                generation,adapter.instance_entry.candidate_epoch,nonce,2,deadline));
            result=data_request(0);
            printf("SIMULATION LAB_ONLY cycle=%u TX_PULL status_windows=0x%08X (stub mapped) old_remaining_100ns=%llu new_remaining_100ns=%llu generation=%llu admission=%llu\n",
                cycle,result==STATUS_ACCESS_DENIED ? 0xC0000022u : (unsigned)result,
                (unsigned long long)(old-now),(unsigned long long)(deadline-now),
                (unsigned long long)generation,(unsigned long long)number);
            fflush(stdout);
            assert(result==STATUS_SUCCESS && last_info==60 && !adapter.resources.tx->count);
            run_worker(); assert(receive_calls==(int)cycle && !adapter.trial_link_owner.rx_effects);
            assert(handle.FsContext==cf && number==initial_number && !pending_workitem);
        }
        printf("SIMULATION LAB_ONLY 12 renewals: TX=12 RX=12 same session/admission; no performance claim\n");
    } else if(!strcmp(argv[1],"renew-tx-race") || !strcmp(argv[1],"renew-tx-race-expect-denied")) {
        pthread_t tx; int denied=!strcmp(argv[1],"renew-tx-race-expect-denied");
        KVP_CONTROL_FILE_LAB *cf=handle.FsContext; ULONG64 old=deadline, newer;
        native_copy(); assert(adapter.resources.tx->count==1); tx_hook_enabled=1;
        assert(!pthread_create(&tx,NULL,tx_request_thread,NULL));
        pthread_mutex_lock(&tx_hook_lock);
        while(!tx_hook_entered) pthread_cond_wait(&tx_hook_cond,&tx_hook_lock);
        pthread_mutex_unlock(&tx_hook_lock);
        renew_control(); newer=cf->session.lease.session.deadline;
        pthread_mutex_lock(&tx_hook_lock); tx_hook_continue=1;
        pthread_cond_broadcast(&tx_hook_cond); pthread_mutex_unlock(&tx_hook_lock);
        assert(!pthread_join(tx,NULL));
        printf("TX_PULL status_windows=0x%08X (stub mapped), old_remaining_100ns=%llu new_remaining_100ns=%llu generation=%llu admission=%llu\n",
            tx_thread_status==STATUS_ACCESS_DENIED ? 0xC0000022u : (unsigned)tx_thread_status,
            (unsigned long long)(old-atomic_load(&ticks)),(unsigned long long)(newer-atomic_load(&ticks)),
            (unsigned long long)adapter.instance_entry.generation,(unsigned long long)number);
        fflush(stdout);
        assert(tx_thread_status==(denied ? STATUS_ACCESS_DENIED : STATUS_SUCCESS));
        if(!denied) assert(last_info==60 && !adapter.resources.tx->count);
    } else if(!strcmp(argv[1],"renew-rx-pending") || !strcmp(argv[1],"renew-rx-expire") ||
              !strcmp(argv[1],"renew-rx-pause") || !strcmp(argv[1],"renew-rx-revoke") ||
              !strcmp(argv[1],"renew-rx-cleanup") || !strcmp(argv[1],"renew-rx-old-deadline")) {
        int alive=!strcmp(argv[1],"renew-rx-pending") || !strcmp(argv[1],"renew-rx-old-deadline");
        ULONG64 extended;
        assert(data_request(1)==STATUS_SUCCESS && pending_workitem);
        renew_control();
        extended=((KVP_CONTROL_FILE_LAB *)handle.FsContext)->session.lease.session.deadline;
        if(!strcmp(argv[1],"renew-rx-old-deadline")) {
            KVP_CONTROL_FILE_LAB *cf=handle.FsContext; ULONG64 newer=cf->session.lease.session.deadline;
            assert(newer>deadline);
            assert(KvpLinkOwnerTrialPumpHeartbeat(&adapter.trial_link_owner,&cf->binding,&cf->session,
                adapter.instance_entry.generation,adapter.instance_entry.candidate_epoch,nonce,1,newer));
            assert(KvpLinkOwnerTrialPumpHeartbeat(&adapter.trial_link_owner,&cf->binding,&cf->session,
                adapter.instance_entry.generation,adapter.instance_entry.candidate_epoch,nonce,2,newer));
            atomic_store(&ticks,deadline+1);
            printf("RX_WORKER old_expired_by_100ns=1 new_remaining_100ns=%llu generation=%llu admission=%llu\n",
                (unsigned long long)(newer-deadline-1),(unsigned long long)adapter.instance_entry.generation,
                (unsigned long long)number);
        }
        if(!strcmp(argv[1],"renew-rx-expire")) {
            KVP_CONTROL_FILE_LAB *cf=handle.FsContext;
            atomic_store(&ticks,cf->session.lease.session.deadline);
        }
        if(!strcmp(argv[1],"renew-rx-pause")) {
            assert(KvpLinkOwnerTrialBeginPause(&adapter.trial_link_owner,pause_drained,&adapter)==1);
            KvpDataCandidateStopByInstance(&adapter.instance_entry);
        }
        if(!strcmp(argv[1],"renew-rx-revoke")) {
            UCHAR b[24]={0}; memcpy(b,"KVX1",4); b[4]=1; b[8]=3;
            assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0)==STATUS_DEVICE_BUSY);
        }
        if(!strcmp(argv[1],"renew-rx-cleanup")) close_control();
        run_worker();
        printf("RX_PUSH status_windows=0x00000000 (stub mapped) worker_indications=%d old_remaining_100ns=%lld new_remaining_100ns=%lld generation=%llu admission=%llu\n",
            receive_calls,(long long)deadline-(long long)atomic_load(&ticks),
            (long long)extended-(long long)atomic_load(&ticks),
            (unsigned long long)adapter.instance_entry.generation,(unsigned long long)number);
        fflush(stdout);
        assert(receive_calls==alive && !adapter.trial_link_owner.rx_effects);
        if(!alive && handle.FsContext) timer_callback(NULL,timer_context,NULL,NULL);
    } else if(!strcmp(argv[1],"renew-effect-identity")) {
        KVP_TRIAL_EFFECT_LAB fx={0}; KVP_CONTROL_FILE_LAB *cf=handle.FsContext;
        KVP_SESSION_RESERVATION_LAB r={0}; KVP_LINK_TUPLE_TRIAL_LAB original;
        assert(KvpDataCandidateTxAcquire(&adapter.instance_entry,&r));
        assert(KvpDataCandidateEffectAcquireTrial(&cf->session,r.instance,KVP_LINK_EFFECT_TX_TRIAL,&fx));
        KvpDataCandidateTxRelease(&r); original=fx.tuple;
        renew_control(); assert(KvpDataCandidateEffectCurrentTrial(&fx));
        fx.tuple.deadline=cf->session.lease.session.deadline+1;
        assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        fx.tuple.lease_nonce[0]^=1; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        fx.tuple.kvp3_session_id[0]^=1; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        ++fx.tuple.claim_generation; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        ++fx.tuple.availability_epoch; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        ++fx.tuple.instance_generation; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        fx.tuple.file_token=NULL; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        fx.tuple.session_token=NULL; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        fx.tuple.claimant=NULL; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        ++fx.tuple.luid; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        fx.tuple.attested_flags^=1; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        fx.tuple.deadline=0; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); fx.tuple=original;
        ++fx.number; assert(!KvpDataCandidateEffectCurrentTrial(&fx)); --fx.number;
        assert(KvpDataCandidateEffectCurrentTrial(&fx));
        assert(KvpDriverTrialEffectRelease(&fx)==NDIS_STATUS_SUCCESS);
    } else if(!strcmp(argv[1],"rx-order")) {
        frame_marker=1; assert(data_request(1)==STATUS_SUCCESS);
        frame_marker=2; assert(data_request(1)==STATUS_SUCCESS);
        assert(second_workitem && adapter.trial_link_owner.rx_effects==2 && adapter.sends_active==2);
        expected_marker=2;
        { NDIS_HANDLE h=second_workitem; second_workitem=NULL; second_callback(second_context,h); }
        assert(receive_calls==1 && adapter.trial_link_owner.rx_effects==1);
        expected_marker=1; run_worker();
        assert(receive_calls==2 && !adapter.trial_link_owner.rx_effects && !adapter.sends_active);
    } else if(!strcmp(argv[1],"current-expiry-cleanup") || !strcmp(argv[1],"current-rollback-cleanup")) {
        KVP_TRIAL_EFFECT_LAB fx={0}; KVP_CONTROL_FILE_LAB *cf=handle.FsContext;
        KVP_SESSION_RESERVATION_LAB r={0}; pthread_t current,closing;
        assert(KvpFileBindingBeginControl(&cf->binding) && KvpDataCandidateTxAcquire(&adapter.instance_entry,&r));
        assert(KvpDataCandidateEffectAcquireTrial(&cf->session,r.instance,KVP_LINK_EFFECT_RX_TRIAL,&fx));
        KvpDataCandidateTxRelease(&r); KvpFileBindingEndControl(&cf->binding);
        atomic_store(&ticks,101);
        assert(!pthread_create(&current,NULL,current_late,&fx));
        pthread_mutex_lock(&clock_mutex);
        while(!clock_entered) pthread_cond_wait(&clock_cond,&clock_mutex);
        pthread_mutex_unlock(&clock_mutex);
        assert(!pthread_create(&closing,NULL,close_while_current,NULL));
        while(!atomic_load(&cleanup_started)) { }
        atomic_store(&ticks,!strcmp(argv[1],"current-rollback-cleanup") ? 100 : deadline);
        pthread_mutex_lock(&clock_mutex); clock_continue=1; pthread_cond_broadcast(&clock_cond);
        pthread_mutex_unlock(&clock_mutex);
        assert(!pthread_join(current,NULL) && !pthread_join(closing,NULL));
        assert(!final_current && cleanup_sealed && !handle.FsContext && !adapter.instance_entry.candidate_session);
        assert(adapter.trial_link_owner.tuple_closed && adapter.trial_link_owner.rx_effects==1);
        /* Current and Release DO NOT overlap. Session/file have now been
         * destroyed; only the independent pin/opaque tuple survive. */
        assert(KvpDriverTrialEffectRelease(&fx)==NDIS_STATUS_SUCCESS);
    } else if(!strcmp(argv[1],"release")) {
        KVP_TRIAL_EFFECT_LAB fx={0},copy,all[KVP_LINK_EFFECT_CAPACITY_TRIAL+1]={0};
        KVP_CONTROL_FILE_LAB *cf=handle.FsContext;
        KVP_SESSION_RESERVATION_LAB r={0}; pthread_t a,b; ULONG i,before;
        assert(KvpFileBindingBeginControl(&cf->binding) && KvpDataCandidateTxAcquire(&adapter.instance_entry,&r));
        assert(KvpDataCandidateEffectAcquireTrial(&cf->session,r.instance,KVP_LINK_EFFECT_TX_TRIAL,&fx));
        assert(KvpDataCandidateEffectCurrentTrial(&fx)); copy=fx;
        assert(KvpDriverTrialEffectRelease(&copy)==NDIS_STATUS_INVALID_DATA);
        assert(!pthread_create(&a,NULL,release_fx,&fx) && !pthread_create(&b,NULL,release_fx,&fx));
        assert(!pthread_join(a,NULL) && !pthread_join(b,NULL) && atomic_load(&release_success)==1);
        for(i=0;i<KVP_LINK_EFFECT_CAPACITY_TRIAL;++i)
            assert(KvpDataCandidateEffectAcquireTrial(&cf->session,r.instance,KVP_LINK_EFFECT_TX_TRIAL,&all[i]));
        before=adapter.instance_entry.users.users;
        assert(!KvpDataCandidateEffectAcquireTrial(&cf->session,r.instance,KVP_LINK_EFFECT_TX_TRIAL,&all[i]));
        assert(adapter.instance_entry.users.users==before && !all[i].instance && !all[i].release_owner);
        for(i=0;i<KVP_LINK_EFFECT_CAPACITY_TRIAL;++i) assert(KvpDriverTrialEffectRelease(&all[i])==NDIS_STATUS_SUCCESS);
        KvpDataCandidateTxRelease(&r); KvpFileBindingEndControl(&cf->binding);
    } else {
        int expiry=!strcmp(argv[1],"rx-expire"),pause=!strcmp(argv[1],"rx-pause"),revoke=!strcmp(argv[1],"rx-revoke");
        if(!strcmp(argv[1],"rx-close")) close_on_irp=1;
        if(!strcmp(argv[1],"rx-alloc")) fail_after_irp=1;
        if(!strcmp(argv[1],"rx-item")) fail_workitem=1;
        assert(data_request(1)==STATUS_SUCCESS); kvp_test_alloc_fail_after=-1;
        if(!strcmp(argv[1],"rx-close") || !strcmp(argv[1],"rx-alloc") || !strcmp(argv[1],"rx-item")) {
            assert(!pending_workitem && !adapter.trial_link_owner.rx_effects && !adapter.sends_active);
        } else {
            assert(pending_workitem && adapter.trial_link_owner.rx_effects==1 && adapter.sends_active==1);
            if(expiry) atomic_store(&ticks,deadline);
            if(pause) {
                assert(KvpLinkOwnerTrialBeginPause(&adapter.trial_link_owner,pause_drained,&adapter)==1);
                KvpDataCandidateStopByInstance(&adapter.instance_entry);
            }
            if(revoke) {
                UCHAR b[24]={0}; memcpy(b,"KVX1",4); b[4]=1; b[8]=3;
                assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0)==STATUS_DEVICE_BUSY);
            }
            if(!expiry && !pause && !revoke) close_on_receive=1;
            run_worker();
            assert(receive_calls==(expiry || pause || revoke ? 0 : 1));
            assert(!adapter.trial_link_owner.rx_effects && !adapter.sends_active);
            if(expiry || pause || revoke) timer_callback(NULL,timer_context,NULL,NULL);
            if(pause) assert(pause_callbacks==1);
        }
    }
    finish_control();
    printf("PASS LAB_ONLY private effect probe: %s; owner effects tested, NDIS lifetime NOT qualified\n",argv[1]);
    return 0;
}
