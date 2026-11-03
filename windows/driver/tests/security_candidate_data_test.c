/* LAB_ONLY: real control/session dispatch, synthetic adapter and NDIS. */
#include "kvp_control_device_lab.h"
#include "kvp_session_state_lab.h"
#include "kvp_data_bridge_contract_lab.h"
#include "ndis_data_candidate_lab.h"
#include "ndis_receive_lab.h"
#include "ndis_rx_worker_lab.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdatomic.h>
static ULONG64 ticks = 100;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include <sched.h>
static int recovery_reentry;
static int allow_commit, committed;
static int issue(int major,ULONG code,UCHAR *buffer,ULONG in,ULONG out,ULONG *info);
#include "trial_effect_closed_stubs.h"
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPopTrial(KVP_NDIS_QUEUE *queue,UCHAR *destination,
    ULONG capacity,ULONG *length,const KVP_LINK_TUPLE_TRIAL_LAB *tuple,ULONG64 number)
{ (void)queue; (void)destination; (void)capacity; (void)length; (void)tuple; (void)number;
  assert(!"hard-deny must not pop trial data"); return KVP_QUEUE_POP_INVALID; }
VOID KvpDriverTrialSessionRevoked(KVP_INSTANCE_ENTRY_LAB *entry) { assert(entry != NULL); committed=0; }
ULONG64 KvpDriverTrialPrepareLinkOwner(KVP_INSTANCE_ENTRY_LAB *entry, const KVP_LINK_TUPLE_TRIAL_LAB *tuple)
{ assert(entry && tuple); return allow_commit ? 7 : 0; }
ULONG64 KvpDriverTrialCommitPrepared(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 tx_deadline, ULONG64 rx_deadline)
{
    assert(entry && tuple && number && tx_deadline>ticks && rx_deadline>ticks);
    if (!allow_commit) return 0;
    committed=1; return number;
}
BOOLEAN KvpDriverTrialPumpHeartbeat(KVP_INSTANCE_ENTRY_LAB *entry,
    KVP_FILE_BINDING_LAB *binding, KVP_SESSION_STATE_LAB *state,
    const UCHAR nonce[16], ULONG direction, ULONG64 deadline)
{ assert(entry && binding && state && nonce && direction && deadline); return (BOOLEAN)committed; }
static int trial_link_drained=1;
BOOLEAN KvpDriverTrialRenewPrepared(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 ttl, ULONG64 *deadline)
{ assert(entry && tuple && number && ttl && deadline); return FALSE; }
BOOLEAN KvpDriverTrialLinkRevocationDrained(KVP_INSTANCE_ENTRY_LAB *entry)
{
    assert(entry != NULL);
    if (recovery_reentry) {
        recovery_reentry=0;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,NULL,0,0,NULL)==STATUS_ACCESS_DENIED);
    }
    return (BOOLEAN)trial_link_drained;
}
static pthread_mutex_t kvl_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t kvl_cond=PTHREAD_COND_INITIALIZER;
static _Thread_local int kvl_pause_clock;
static int kvl_clock_entered, kvl_clock_release;
static atomic_int kvl_cleanup_started, kvl_cleanup_done;
static atomic_int kpc_started, kpc_done;
#endif

typedef struct {
    EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; KVP_SESSION_STATE_LAB session;
    int has_session, revoke_in_progress, revoke_completed;
    UCHAR revoke_nonce[16]; int candidate_purged; ULONG candidate_rx_active;
    PVOID candidate_owner; int candidate_command_busy, candidate_data_ready;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    NDIS_SPIN_LOCK admission_lock;
    int recovery_ready, pumps_ready, recovery_closing, recovery_in_progress;
    ULONG pump_mask; ULONG64 pump_luid, pump_generation, pump_epoch;
    ULONG64 pump_seen_tx, pump_seen_rx, active_admission_number; UCHAR pump_nonce[16]; int pump_terminal;
#endif
} TEST_FILE;
static KVP_CONTROL_DEVICE_LAB control;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static KVP_ADAPTER_RESOURCES resources;
static DEVICE_OBJECT device;
static PDRIVER_DISPATCH *dispatch;
static FILE_OBJECT file;
static int mode, effects, finishes, completions, queued, tx_success, tx_handoffs, rx_success;
static atomic_int irp_completed;
static int reenter_cleanup, resolver_allowed=1, submits, requestor_allowed=1;
static int issue(int major,ULONG code,UCHAR *buffer,ULONG in,ULONG out,ULONG *info);
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc)
{
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (kvl_pause_clock) {
        pthread_mutex_lock(&kvl_lock); kvl_clock_entered=1;
        pthread_cond_broadcast(&kvl_cond);
        while(!kvl_clock_release) pthread_cond_wait(&kvl_cond,&kvl_lock);
        pthread_mutex_unlock(&kvl_lock); kvl_pause_clock=0;
    }
#endif
    *qpc=0; return ticks;
}
void *KvpTestAllocate(size_t n) { return calloc(1,n); }
void KvpTestFree(void *p) { free(p); }
void KvpTestComplete(PIRP irp)
{
    ++irp->complete; irp_completed=1;
    if (reenter_cleanup && irp->stack.MajorFunction==IRP_MJ_DEVICE_CONTROL &&
        irp->stack.Parameters.DeviceIoControl.IoControlCode==KVP_IOCTL_RX_PUSH_LAB) {
        reenter_cleanup=0;
        assert(issue(IRP_MJ_CLEANUP,0,NULL,0,0,NULL)==STATUS_SUCCESS);
        assert(issue(IRP_MJ_CLOSE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    }
}
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { return (BOOLEAN)(irp->RequestorMode==1); }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE h, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,PDEVICE_OBJECT *o,NDIS_HANDLE *r)
{ assert(h && a); dispatch=a->MajorFunctions; *o=&device; *r=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
void KvpNdisQueueClear(KVP_NDIS_QUEUE *q) { (void)q; queued=0; }
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *entry)
{ assert(entry==&instance); queued=0; return NDIS_STATUS_SUCCESS; }
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *entry, KVP_ADAPTER_DATA_VIEW_LAB *view)
{
    assert(entry==&instance && view);
    if (!resolver_allowed) return FALSE;
    if (mode==1) { KvpDataCandidateStopByInstance(&instance); assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS); }
    if (mode==3) ticks+=10000000;
    memset(view,0,sizeof(*view)); view->resources=&resources; view->miniport=&device;
    return TRUE; /* synthetic availability */
}
NDIS_STATUS KvpRxWorkerSubmit(KVP_RX_RETIREMENT_LAB *owner,const KVP_RX_RETIREMENT_TICKET *stage,
    const KVP_RX_RETIREMENT_WORKER_TICKET *worker)
{
    KVP_RX_RETIREMENT_WORKER_TICKET submitted={0}; KVP_RX_RETIREMENT_TICKET taken={0};
    UCHAR frame[1514]; ULONG size=0;
    assert(irp_completed && effects==0);
    ++submits;
    assert(KvpRxRetirementWorkerTransferToSubmit(owner,worker,&submitted)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(owner,stage,&submitted)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementTake(owner,frame,sizeof(frame),&size,&submitted,&taken)==NDIS_STATUS_SUCCESS);
    assert(size==60);
    assert(KvpRxIndicateCopy(&device,&device,frame,size)==NDIS_STATUS_SUCCESS);
    KvpOidRecordRxSuccess(&resources.oid,frame,size);
    assert(KvpRxRetirementRelease(owner,&taken)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerRelease(owner,&submitted)==NDIS_STATUS_SUCCESS);
    return NDIS_STATUS_SUCCESS;
}
BOOLEAN KvpAdapterCandidateRxAcquire(KVP_SESSION_RESERVATION_LAB *session,KVP_ADAPTER_RX_REF_LAB *ref)
{
    assert(session->instance==&instance && session->session);
    ref->instance=&instance; ref->adapter=&device; ref->resources=&resources; ref->miniport=&device;
    return TRUE;
}
NDIS_STATUS KvpAdapterCandidateRxFinish(KVP_ADAPTER_RX_REF_LAB *ref,KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{ assert(ref->instance==&instance); ++finishes; memset(ref,0,sizeof(*ref)); if(mode==2) ticket->miniport=&device; return NDIS_STATUS_SUCCESS; }
VOID KvpAdapterCandidatePauseComplete(KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{ if(ticket->miniport) { assert(irp_completed); ++completions; ticket->miniport=NULL; } }
NDIS_STATUS KvpOidQuery(KVP_OID_STATE *state,NDIS_OID oid,VOID *buffer,ULONG cap,UINT *written,UINT *needed)
{ assert(state==&resources.oid && oid==OID_GEN_MAXIMUM_TOTAL_SIZE && cap>=sizeof(ULONG)); *(ULONG*)buffer=1514; *written=sizeof(ULONG); *needed=0; return NDIS_STATUS_SUCCESS; }
VOID KvpOidRecordTxServiceHandoff(KVP_OID_STATE *state,ULONG len)
{ assert(state==&resources.oid && len==60); ++tx_handoffs; }
VOID KvpOidRecordTxSuccess(KVP_OID_STATE *state,const UCHAR dst[6],ULONG len)
{ assert(state==&resources.oid && dst && len==60); ++tx_success; }
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state,const UCHAR dst[6],ULONG len)
{ assert(state==&resources.oid && dst && len==60 && effects==1); ++rx_success; }
int KvpOidAcceptDestination(KVP_OID_STATE *state,const UCHAR *dst,const UCHAR *mac)
{ assert(state==&resources.oid && dst && mac); return 1; }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter,NDIS_HANDLE pool,const UCHAR *frame,ULONG len)
{
    assert(irp_completed && adapter==&device && pool==&device && frame && len==60); ++effects;
    /* Simulate a Pause beginning after adapter admission. */
    if(mode==2) KvpDataCandidateStopByInstance(&instance);
    return NDIS_STATUS_SUCCESS;
}
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPop(KVP_NDIS_QUEUE *q,UCHAR *dst,ULONG cap,ULONG *length)
{
    assert(q==resources.tx && dst && length); *length=0;
    if(!queued) return KVP_QUEUE_POP_EMPTY;
    if(cap<60) { *length=60; return KVP_QUEUE_POP_SHORT; }
    memset(dst,0x5a,60); *length=60; queued=0; return KVP_QUEUE_POP_FRAME;
}
static void put64(UCHAR *p,ULONG64 n) { int i; for(i=0;i<8;i++) p[i]=(UCHAR)(n>>(8*i)); }
static int issue(int major,ULONG code,UCHAR *buffer,ULONG in,ULONG out,ULONG *info)
{
    IRP irp={0}; int status; irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=&file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=in; irp.stack.Parameters.DeviceIoControl.OutputBufferLength=out;
    irp.AssociatedIrp.SystemBuffer=buffer; irp.RequestorMode=requestor_allowed; irp_completed=0;
    status=dispatch[major](&device,&irp); assert(irp.complete==1); if(info) *info=(ULONG)irp.IoStatus.Information; return status;
}
static void activate_current_ttl(ULONG64 ttl)
{
    UCHAR b[88]={0};
    memset(b,0,sizeof(b)); memcpy(b,"KVA1",4); b[4]=1; put64(b+8,42); put64(b+16,instance.generation);
    b[24]=1; b[40]=2; b[45]=1; b[48]=2; b[64]=3; put64(b+80,ttl);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,b,88,16,NULL)==STATUS_SUCCESS);
}
static void activate_current(void) { activate_current_ttl(10000000); }
static void start(void)
{
    UCHAR b[24]={0}; assert(issue(IRP_MJ_CREATE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    memcpy(b,"KVB1",4); b[4]=1; put64(b+8,42); put64(b+16,instance.generation);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0,NULL)==STATUS_SUCCESS);
    activate_current();
}
static void close_file(void)
{ assert(issue(IRP_MJ_CLEANUP,0,NULL,0,0,NULL)==STATUS_SUCCESS); assert(issue(IRP_MJ_CLOSE,0,NULL,0,0,NULL)==STATUS_SUCCESS); }
static void frame(UCHAR *b,int rx)
{ memset(b,0,128); memcpy(b,"KVK1",4); b[4]=1; b[5]=(UCHAR)(rx?2:1); b[8]=1; b[24]=2; put64(b+40,instance.generation); if(rx) b[48]=60; }
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
static void assert_kvl_no_ack(const char *state)
{
    static const ULONG output_sizes[]={0,1,32,72,79,80,81,96};
    UCHAR storage[112], before[112], *buffer=storage+8;
    unsigned int i;
    for(i=0;i<sizeof(output_sizes)/sizeof(output_sizes[0]);++i) {
        ULONG info=99;
        memset(storage,0xa5,sizeof(storage)); memset(buffer,0,72);
        memcpy(buffer,"KVL1",4); buffer[4]=1; put64(buffer+8,42);
        put64(buffer+16,instance.generation); put64(buffer+24,instance.candidate_epoch);
        buffer[32]=3; buffer[48]=1; buffer[64]=7;
        memcpy(before,storage,sizeof(storage));
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,
            buffer,72,output_sizes[i],&info)!=STATUS_SUCCESS);
        /* Same METHOD_BUFFERED storage: neither a prefix nor an 80-byte
         * prepared ACK may leak on an error. Include both outer canaries. */
        assert(!info && !memcmp(storage,before,sizeof(storage)));
    }
    printf("PASS LAB_ONLY: KVL1 sans ACK partiel (%s), huit tailles de sortie\n",state);
}
static void *kvl_worker(void *arg)
{
    UCHAR b[80]={0}; ULONG info=99; (void)arg;
    memcpy(b,"KVL1",4); b[4]=1; put64(b+8,42); put64(b+16,instance.generation);
    put64(b+24,instance.candidate_epoch); b[32]=3; b[48]=1; b[64]=7;
    kvl_pause_clock=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_ACCESS_DENIED);
    assert(info==0); return NULL;
}
static void *kvl_cleanup_worker(void *arg)
{
    (void)arg; atomic_store(&kvl_cleanup_started,1);
    assert(issue(IRP_MJ_CLEANUP,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    atomic_store(&kvl_cleanup_done,1); return NULL;
}
static void *kpc_worker(void *arg)
{
    UCHAR b[24]={0}; (void)arg; memcpy(b,"KPC1",4); b[4]=1; b[8]=3;
    atomic_store(&kpc_started,1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_CANCEL_TRIAL_LAB,b,24,0,NULL)==STATUS_SUCCESS);
    atomic_store(&kpc_done,1); return NULL;
}
#endif
int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[128]; ULONG info;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    int competing_claimant;
#endif
    resources.tx=(KVP_NDIS_QUEUE*)&device; resources.rx_nbl_pool=&device; resources.initialized=1;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&device,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    {
        TEST_FILE *armed;
        unsigned int direction;
        ticks=100;
        assert(issue(IRP_MJ_CREATE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
        memset(b,0,sizeof(b)); memcpy(b,"KVB2",4); b[4]=2;
        put64(b+8,42); put64(b+16,instance.generation);
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RECOVER_BIND_TRIAL_LAB,b,24,48,&info)==STATUS_SUCCESS);
        armed=(TEST_FILE *)file.FsContext;
        activate_current_ttl(100000000);
        for(direction=1;direction<=2;++direction) {
            memset(b,0,sizeof(b)); memcpy(b,"KPR1",4); b[4]=1; b[8]=(UCHAR)direction;
            put64(b+16,42); put64(b+24,instance.generation);
            put64(b+32,instance.candidate_epoch); b[40]=3;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
            memcpy(b,"KPH1",4);
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
            if (direction==1) {
                allow_commit=1;
                assert_kvl_no_ack("KVB2 et une seule presence, commit double permissif");
                assert(!committed && !armed->active_admission_number);
                allow_commit=0;
            }
        }
        assert(armed->pumps_ready && !committed);
        /* Even when the commit double would accept, stale epoch and nonce
         * must fail the real dispatch's reservation/lease comparison. */
        allow_commit=1;
        memset(b,0,sizeof(b)); memcpy(b,"KVL1",4); b[4]=1;
        put64(b+8,42); put64(b+16,instance.generation); put64(b+24,instance.candidate_epoch+1);
        b[32]=3; b[48]=1; b[64]=7; info=99;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_ACCESS_DENIED);
        assert(!info && !committed && !armed->active_admission_number);
        put64(b+24,instance.candidate_epoch); b[32]=4; info=99;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_ACCESS_DENIED);
        assert(!info && !committed && !armed->active_admission_number);
        puts("PASS LAB_ONLY: stale epoch and nonce cannot commit with permissive owner double");
        memset(b,0,sizeof(b)); memcpy(b,"KVL1",4); b[4]=1;
        put64(b+8,42); put64(b+16,instance.generation); put64(b+24,instance.candidate_epoch);
        b[32]=3; b[48]=1; b[64]=7;
        allow_commit=1;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_SUCCESS);
        assert(info==80 && !memcmp(b,"KVL0",4) && committed && armed->active_admission_number==7);
        memset(b,0,sizeof(b)); memcpy(b,"KPH1",4); b[4]=1; b[8]=1;
        put64(b+16,42); put64(b+24,instance.generation); put64(b+32,instance.candidate_epoch); b[40]=3;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
        memset(b,0,sizeof(b)); memcpy(b,"KPC1",4); b[4]=1; b[8]=3;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_CANCEL_TRIAL_LAB,b,24,0,&info)==STATUS_SUCCESS);
        assert(!committed && !armed->active_admission_number && !instance.candidate_session);
        close_file(); allow_commit=0;
        puts("PASS LAB_ONLY: KPR1/KPH1, KVL0 positif 80 octets, KPC1 retire le proprietaire");
    }
    {
        int old_claimant;
        TEST_FILE *recovered;
        assert(KvpInstanceClaim(&registry,42,instance.generation,&old_claimant)==NDIS_STATUS_SUCCESS);
        assert(issue(IRP_MJ_CREATE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
        memset(b,0,sizeof(b)); memcpy(b,"KVB2",4); b[4]=2;
        put64(b+8,42); put64(b+16,instance.generation); info=99;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RECOVER_BIND_TRIAL_LAB,b,24,48,&info)==STATUS_ACCESS_DENIED && info==0);
        close_file();
        KvpInstanceReleaseClaim(&registry,42,instance.generation,&old_claimant);
        assert(issue(IRP_MJ_CREATE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
        {
            static const ULONG invalid_sizes[]={0,47,49};
            unsigned int k;
            for(k=0;k<sizeof(invalid_sizes)/sizeof(invalid_sizes[0]);++k) {
                memset(b,0,sizeof(b)); memcpy(b,"KVB2",4); b[4]=2;
                put64(b+8,42); put64(b+16,instance.generation); info=99;
                assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RECOVER_BIND_TRIAL_LAB,b,24,invalid_sizes[k],&info)==STATUS_INVALID_PARAMETER && info==0);
                assert(!((TEST_FILE *)file.FsContext)->recovery_ready);
            }
        }
        memset(b,0,sizeof(b)); memcpy(b,"KVB2",4); b[4]=2;
        put64(b+8,42); put64(b+16,instance.generation); info=99;
        recovery_reentry=1;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RECOVER_BIND_TRIAL_LAB,b,24,48,&info)==STATUS_SUCCESS && info==48);
        assert(!recovery_reentry);
        assert(!memcmp(b,"KBR0",4) && b[4]==1 && !memcmp(b+24,id,16) && !memcmp(b+40,mac,6));
        recovered=(TEST_FILE *)file.FsContext;
        assert(recovered->recovery_ready && !recovered->pumps_ready && !recovered->recovery_in_progress);
        activate_current_ttl(100000000);
        {
            unsigned int direction;
            for(direction=1;direction<=2;++direction) {
                memset(b,0,sizeof(b)); memcpy(b,"KPR1",4); b[4]=1; b[8]=(UCHAR)direction;
                put64(b+16,42); put64(b+24,instance.generation);
                put64(b+32,instance.candidate_epoch); b[40]=3;
                assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS && info==0);
            }
            assert(recovered->pump_mask==3 && !recovered->pumps_ready);
            assert_kvl_no_ack("deux reservations logiques, workers non prouves");
            memset(b,0,sizeof(b)); memcpy(b,"KPH1",4); b[4]=1; b[8]=1;
            put64(b+16,42); put64(b+24,instance.generation);
            put64(b+32,instance.candidate_epoch); b[40]=4;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_ACCESS_DENIED);
            assert(!recovered->pump_seen_tx && !recovered->pumps_ready);
            b[40]=3;
            put64(b+24,instance.generation+1);
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_ACCESS_DENIED);
            assert(!recovered->pump_seen_tx && !recovered->pumps_ready);
            put64(b+24,instance.generation);
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
            assert(recovered->pump_seen_tx && !recovered->pumps_ready);
            b[8]=2;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
            assert(recovered->pump_seen_rx && recovered->pumps_ready);
            assert_kvl_no_ack("presence fraiche des deux workers, datapath ferme");
            ticks+=10000001;
            assert_kvl_no_ack("presence expiree, aucun ACK");
            assert(!recovered->pumps_ready);
            b[8]=1;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
            assert(!recovered->pumps_ready);
            b[8]=2;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
            assert(recovered->pumps_ready);
            ticks=100;
            KvpDataCandidateStopByInstance(&instance);
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_ACCESS_DENIED);
            assert(!recovered->pumps_ready && !recovered->pump_seen_tx && !recovered->pump_seen_rx);
            assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
            memset(b,0,sizeof(b)); memcpy(b,"KPC1",4); b[4]=1; b[8]=3;
            b[8]=4;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_CANCEL_TRIAL_LAB,b,24,0,&info)==STATUS_ACCESS_DENIED);
            assert(recovered->pump_mask==3 && !recovered->pump_terminal);
            b[8]=3;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_CANCEL_TRIAL_LAB,b,24,0,&info)==STATUS_SUCCESS);
            assert(!recovered->pump_mask && !recovered->pumps_ready &&
                !recovered->pump_seen_tx && !recovered->pump_seen_rx && recovered->pump_terminal);
            memset(b,0,sizeof(b)); memcpy(b,"KPH1",4); b[4]=1; b[8]=1;
            put64(b+16,42); put64(b+24,instance.generation);
            put64(b+32,instance.candidate_epoch); b[40]=3;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_ACCESS_DENIED);
            memset(b,0,sizeof(b)); memcpy(b,"KPR1",4); b[4]=1; b[8]=1;
            put64(b+16,42); put64(b+24,instance.generation);
            put64(b+32,instance.candidate_epoch+1); b[40]=3;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB,b,56,0,&info)==STATUS_ACCESS_DENIED);
            assert(!recovered->pump_mask);
            put64(b+32,instance.candidate_epoch);
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB,b,56,0,&info)==STATUS_ACCESS_DENIED);
            assert(!recovered->pump_mask);
        }
        assert_kvl_no_ack("recovery bind confirme, pompes non attestees");
        assert(issue(IRP_MJ_CLEANUP,0,NULL,0,0,NULL)==STATUS_SUCCESS);
        assert(!recovered->pump_mask && !recovered->pumps_ready);
        assert(issue(IRP_MJ_CLOSE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    }
#endif
    /* KVB1 is deliberately insufficient even with a lease, both current
     * worker samples and an owner double configured to allow commit. */
    start();
    {
        TEST_FILE *legacy=(TEST_FILE *)file.FsContext;
        unsigned int direction;
        ticks=100; allow_commit=1;
        for(direction=1;direction<=2;++direction) {
            memset(b,0,sizeof(b)); memcpy(b,"KPR1",4); b[4]=1; b[8]=(UCHAR)direction;
            put64(b+16,42); put64(b+24,instance.generation);
            put64(b+32,instance.candidate_epoch); b[40]=3;
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
            memcpy(b,"KPH1",4);
            assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
        }
        assert(!legacy->recovery_ready && legacy->pumps_ready);
        assert_kvl_no_ack("KVB1, bail et deux presences, commit double permissif");
        assert(!committed && !legacy->active_admission_number);
        queued=1; frame(b,0); info=99;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,128,&info)==STATUS_ACCESS_DENIED);
        assert(!info && queued==1 && !tx_handoffs);
        frame(b,1); info=99;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_ACCESS_DENIED);
        assert(!info && !effects && !submits);
        close_file(); allow_commit=0; queued=0;
        puts("PASS LAB_ONLY: KVB1 cannot arm KVL0 or TX/RX despite fresh presences");
    }
    start();
    {
        TEST_FILE *bound = (TEST_FILE *)file.FsContext;
        UCHAR bad_revoke[24]={0};
        /* KVA1 supplied only instance, organization, nonce and TTL. This
         * executable dispatch test never starts QUIC or either consumer and
         * nevertheless observes candidate_data_ready. Do not interpret KVA1
         * as a readiness attestation or use it to indicate Connected. */
        assert(bound->candidate_data_ready);
        /* This dispatch-only double does not run the real miniport timer.
         * Its lease remains set until an operation inspects it; this is NOT
         * the driver's idle-expiry behavior (covered by link_owner_tuple).
         * No NDIS link status is emitted by this fixture. */
        ticks = bound->session.lease.session.deadline;
        assert(bound->candidate_data_ready && bound->session.lease.active);
        ticks = 100;
        assert(instance.claimant == bound->binding.candidate_claimant &&
               instance.claimant != &bound->binding &&
               instance.candidate_claim_generation == bound->binding.candidate_claim_generation &&
               instance.candidate_claim_generation != 0);
        memcpy(bad_revoke,"KVX1",4); bad_revoke[4]=1; bad_revoke[8]=99;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,
               bad_revoke,24,0,NULL)==STATUS_ACCESS_DENIED);
        assert(bound->candidate_data_ready && !bound->candidate_command_busy);
    }
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* KVX1 cannot acknowledge until the separately observed link has
     * drained. Retrying the same nonce succeeds once that becomes true. */
    memset(b,0,sizeof(b)); memcpy(b,"KVX1",4); b[4]=1; b[8]=3;
    trial_link_drained=0;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0,&info)==STATUS_DEVICE_BUSY);
    assert(instance.trial_revocation_session && !instance.claimant);
    assert_kvl_no_ack("KVX1 en drainage");
    assert(KvpInstanceClaim(&registry,42,instance.generation,&competing_claimant)==NDIS_STATUS_NOT_ACCEPTED);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0,&info)==STATUS_DEVICE_BUSY);
    trial_link_drained=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0,&info)==STATUS_SUCCESS);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0,&info)==STATUS_SUCCESS);
    assert(KvpInstanceClaim(&registry,42,instance.generation,&competing_claimant)==NDIS_STATUS_NOT_ACCEPTED);
    assert(issue(IRP_MJ_CLEANUP,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    assert(KvpInstanceClaim(&registry,42,instance.generation,&competing_claimant)==NDIS_STATUS_NOT_ACCEPTED);
    assert(issue(IRP_MJ_CLOSE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    assert(!instance.trial_revocation_session);
    start();
    /* A bound authenticated handle can read only a snapshot of its epoch;
     * the response must not open readiness or either data IOCTL. */
    memset(b,0,sizeof(b)); memcpy(b,"KVE1",4); b[4]=1; b[8]=3; info=0;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB,b,24,128,&info)==STATUS_SUCCESS);
    assert(info==32 && memcmp(b,"KVE0",4)==0 && b[4]==1 && b[8]==instance.candidate_epoch);
    assert(b[16]==instance.generation && b[24]!=0);
    memset(b,0,sizeof(b)); memcpy(b,"KVE1",4); b[4]=1; b[8]=9;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB,b,24,128,&info)==STATUS_ACCESS_DENIED && info==0);
    requestor_allowed=0;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB,b,24,128,&info)==STATUS_ACCESS_DENIED);
    requestor_allowed=1;
    assert_kvl_no_ack("bail vivant, courtier autorise par doublure");
    requestor_allowed=0;
    assert_kvl_no_ack("handle identique, demandeur non autorise");
    requestor_allowed=1;
    /* Valid syntax and matching bound lease still cannot attest a live
     * transport or pumps. Neither a correct nor stale identity opens it. */
    memset(b,0,sizeof(b)); memcpy(b,"KVL1",4); b[4]=1;
    put64(b+8,42); put64(b+16,instance.generation); put64(b+24,1);
    b[32]=3; b[48]=1; b[64]=7; info=99;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_ACCESS_DENIED && info==0);
    requestor_allowed=0; b[64]=3;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_ACCESS_DENIED && info==0);
    requestor_allowed=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_INVALID_PARAMETER);
    b[64]=7; put64(b+16,instance.generation+1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_ACCESS_DENIED);
    put64(b+16,instance.generation); b[32]=99;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_ACCESS_DENIED);
    /* Real dispatch after successful KVA1, with a permissive resolver stub and
     * a queued frame: neither IOCTL may reach the data path or consume data. */
    queued=1; frame(b,0); info=99;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,128,&info)==STATUS_ACCESS_DENIED);
    assert(info==0 && queued==1 && tx_handoffs==0 && finishes==0);
    frame(b,1); info=99;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_ACCESS_DENIED);
    assert(info==0 && effects==0 && submits==0 && completions==0);
    {
        TEST_FILE *bound=(TEST_FILE *)file.FsContext;
        ticks=bound->session.lease.session.deadline;
        assert_kvl_no_ack("echeance atteinte, puis publication revoquee");
        assert(bound->session.phase==KVP_SESSION_REVOKED && bound->session.lease.sealed &&
            !instance.candidate_session && instance.trial_revocation_session);
        close_file(); ticks=100; start();
    }
    {
        pthread_t active, cancel;
        kvl_clock_entered=kvl_clock_release=0;
        atomic_store(&kpc_started,0); atomic_store(&kpc_done,0);
        assert(pthread_create(&active,NULL,kvl_worker,NULL)==0);
        pthread_mutex_lock(&kvl_lock);
        while(!kvl_clock_entered) pthread_cond_wait(&kvl_cond,&kvl_lock);
        pthread_mutex_unlock(&kvl_lock);
        assert(pthread_create(&cancel,NULL,kpc_worker,NULL)==0);
        while(!atomic_load(&kpc_started)) { }
        assert(!atomic_load(&kpc_done));
        pthread_mutex_lock(&kvl_lock); kvl_clock_release=1;
        pthread_cond_broadcast(&kvl_cond); pthread_mutex_unlock(&kvl_lock);
        assert(pthread_join(active,NULL)==0 && pthread_join(cancel,NULL)==0);
        assert(atomic_load(&kpc_done) && ((TEST_FILE *)file.FsContext)->pump_terminal);
        close_file(); ticks=100; start();
    }
    {
        pthread_t active, cleanup;
        kvl_clock_entered=kvl_clock_release=0;
        assert(pthread_create(&active,NULL,kvl_worker,NULL)==0);
        pthread_mutex_lock(&kvl_lock);
        while(!kvl_clock_entered) pthread_cond_wait(&kvl_cond,&kvl_lock);
        pthread_mutex_unlock(&kvl_lock);
        assert(pthread_create(&cleanup,NULL,kvl_cleanup_worker,NULL)==0);
        while(!atomic_load(&kvl_cleanup_started)) { }
        /* KVL1 owns admission_lock while the clock double is stopped.
         * CLEANUP waits for that lock before sealing. Waiting for its flags
         * here would manufacture a test-only deadlock. */
        assert(!atomic_load(&kvl_cleanup_done));
        pthread_mutex_lock(&kvl_lock); kvl_clock_release=1;
        pthread_cond_broadcast(&kvl_cond); pthread_mutex_unlock(&kvl_lock);
        assert(pthread_join(active,NULL)==0 && pthread_join(cleanup,NULL)==0);
        assert(atomic_load(&kvl_cleanup_done));
        assert_kvl_no_ack("CLEANUP termine sur le meme FILE_OBJECT");
        assert(issue(IRP_MJ_CLOSE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    }
    start();
    memset(b,0,sizeof(b)); memcpy(b,"KVE1",4); b[4]=1; b[8]=3;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB,b,24,128,&info)==STATUS_SUCCESS);
    KvpDataCandidateStopByInstance(&instance);
    assert(instance.trial_revocation_session);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceClaim(&registry,42,instance.generation,&competing_claimant)==NDIS_STATUS_NOT_ACCEPTED);
    assert_kvl_no_ack("Pause/Restart, ancien fichier interdit de readmission");
    memset(b,0,sizeof(b)); memcpy(b,"KVE1",4); b[4]=1; b[8]=3;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB,b,24,128,&info)==STATUS_ACCESS_DENIED && info==0);
    /* CLOSE without proven link drainage must quarantine, even if the timer
     * would finish later: no FILE_OBJECT remains to certify the transition. */
    trial_link_drained=0;
    close_file();
    trial_link_drained=1;
    assert(instance.trial_revocation_session);
    assert(KvpInstanceClaim(&registry,42,instance.generation,&competing_claimant)==NDIS_STATUS_NOT_ACCEPTED);
    assert(issue(IRP_MJ_CREATE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KVB2",4); b[4]=2;
    put64(b+8,42); put64(b+16,instance.generation); info=99;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RECOVER_BIND_TRIAL_LAB,b,24,48,&info)==STATUS_ACCESS_DENIED && info==0);
    close_file();
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: KVL1 concurrent CLEANUP, rundown du fichier simule");
    puts("LAB_ONLY DATA_TRIAL: KVA1 seul ne permet ni TX_PULL ni RX_PUSH");
    return 0;
#endif
    /* Model the ACTIVE-but-not-yet-published ACTIVATE window. */
    KvpDataCandidateUnpublish(&((TEST_FILE *)file.FsContext)->session);
    frame(b,1); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_ACCESS_DENIED && effects==0 && finishes==0);
    assert(KvpDataCandidatePublish(&((TEST_FILE *)file.FsContext)->session)==NDIS_STATUS_SUCCESS);
    frame(b,0); info=99;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,128,&info)==STATUS_SUCCESS && info==0);
    queued=1; frame(b,0); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,20,&info)==STATUS_BUFFER_TOO_SMALL && queued);
    frame(b,0); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,128,&info)==STATUS_SUCCESS && info==60 && !queued && b[0]==0x5a);
    resolver_allowed=0; frame(b,1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_ACCESS_DENIED &&
        effects==0 && submits==0 && ((KVP_RX_RETIREMENT_LAB *)instance.claimant)->pending_stages==0);
    resolver_allowed=1;
    frame(b,1); b[68]=0x81; b[69]=0x00;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_INVALID_PARAMETER && effects==0 && submits==0);
    frame(b,1); b[68]=0x88; b[69]=0xa8;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_INVALID_PARAMETER && effects==0 && submits==0);
    {
        UCHAR oversized[56+1515]={0};
        frame(b,1); memcpy(oversized,b,56); oversized[48]=0xeb; oversized[49]=0x05;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,oversized,sizeof(oversized),0,&info)==STATUS_INVALID_PARAMETER && effects==0 && submits==0);
    }
    mode=1; frame(b,1); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_ACCESS_DENIED && effects==0 && finishes==3);
    close_file(); start(); mode=3; frame(b,1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_ACCESS_DENIED && effects==0 && finishes==3);
    close_file(); start(); mode=0; frame(b,1); put64(b+40,instance.generation+1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_INVALID_PARAMETER && effects==0 && finishes==3);
    mode=2; frame(b,1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_SUCCESS && effects==1 && completions==0 && info==0);
    assert(tx_success==0 && tx_handoffs==1 && rx_success==1);
    close_file();
    /* Complete RX by synchronously invoking CLEANUP/CLOSE in the fake I/O
     * manager. The stage pins the owner until the post-completion discard. */
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    start(); mode=0; frame(b,1); reenter_cleanup=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_SUCCESS &&
        !file.FsContext && effects==1 && !reenter_cleanup);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: KVA1 sets data_ready without a QUIC/consumer attestation; synthetic NDIS");
    puts("LAB_ONLY: TX queue, Pause/Restart lease recheck and RX completion with simulated NDIS"); return 0;
}
