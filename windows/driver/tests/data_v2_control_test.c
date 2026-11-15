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
static int tx_effects, v2_reenter_close;
static atomic_int irp_completed;
BOOLEAN KvpDriverTrialEffectAcquireLocked(KVP_INSTANCE_ENTRY_LAB *entry,const KVP_LINK_TUPLE_TRIAL_LAB *tuple,ULONG64 number,ULONG kind,KVP_TRIAL_EFFECT_LAB *effect,BOOLEAN *terminal)
{ (void)kind; *terminal=FALSE; effect->release_owner=effect; effect->instance=entry; effect->resources=&resources; effect->miniport=&device; effect->tuple=*tuple; effect->number=number; ++tx_effects; return TRUE; }
BOOLEAN KvpDriverTrialEffectCurrentLocked(KVP_INSTANCE_ENTRY_LAB *entry,const KVP_LINK_TUPLE_TRIAL_LAB *tuple,KVP_TRIAL_EFFECT_LAB *effect,BOOLEAN *terminal)
{ (void)entry; (void)tuple; (void)effect; *terminal=FALSE; return TRUE; }
NDIS_STATUS KvpDriverTrialEffectDispose(KVP_TRIAL_EFFECT_LAB *effect)
{ assert(irp_completed && tx_effects>0); --tx_effects; KvpInstanceRelease(effect->instance); free(effect); return NDIS_STATUS_SUCCESS; }
static PDRIVER_DISPATCH *dispatch;
static FILE_OBJECT file;
static int mode, effects, finishes, completions, queued, tx_success, tx_handoffs, rx_success;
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
    if (v2_reenter_close && irp->stack.MajorFunction==IRP_MJ_DEVICE_CONTROL &&
        irp->stack.Parameters.DeviceIoControl.IoControlCode==KVP_IOCTL_DATA_V2_RX) {
        v2_reenter_close=0;
        assert(issue(IRP_MJ_CLEANUP,0,NULL,0,0,NULL)==STATUS_SUCCESS);
        assert(issue(IRP_MJ_CLOSE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
        irp_completed=1;
    }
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

#include "kvp_data_v2_lab.h"
#include "ndis_rx_batch_lab.h"
static int notify_owned, notification_release, jobs_submitted, tx_queued=1, tx_pop_calls;
static NDIS_STATUS rx_prepare_status=NDIS_STATUS_SUCCESS;
LONG KvpEventReferenceLab(ULONG64 h,PVOID *out) { if(h!=3) return STATUS_ACCESS_DENIED; *out=&device; return STATUS_SUCCESS; }
VOID KvpEventReleaseLab(PVOID p) { assert(p==&device); ++notification_release; }
int KvpNdisQueueSetNotification(KVP_NDIS_QUEUE *q,PVOID event,PVOID owner,ULONG64 g)
{ assert(q==resources.tx && event==&device && owner && g); notify_owned=1; return 1; }
VOID KvpNdisQueueClearNotification(KVP_NDIS_QUEUE *q,PVOID owner)
{ assert(q==resources.tx && owner); if(notify_owned) { notify_owned=0; ++notification_release; } }
VOID QueueStatsSnapshot(KVP_NDIS_QUEUE *q,ULONG64 out[32]) { assert(q==resources.tx); memset(out,0,32*sizeof(*out)); out[15]=4; }
VOID KvpRxBatchSnapshotCounters(KVP_RX_BATCH_POOL_LAB *pool,ULONG64 out[32]) { (void)pool; out[20]=1; }
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPopBatchTrial(KVP_NDIS_QUEUE *q,UCHAR *d,ULONG cap,ULONG max,ULONG *n,ULONG *bytes,const KVP_LINK_TUPLE_TRIAL_LAB *tuple,ULONG64 number)
{ assert(q==resources.tx && tuple && number && max); ++tx_pop_calls;
  if(!tx_queued) { *n=0; *bytes=0; return KVP_QUEUE_POP_EMPTY; }
  if(cap<64) return KVP_QUEUE_POP_SHORT;
  memset(d,0,64); d[0]=60; d[4]=0x5a; *n=1; *bytes=64; tx_queued=0; return KVP_QUEUE_POP_FRAME; }
NDIS_STATUS KvpRxBatchPrepareTrial(KVP_SESSION_STATE_LAB *s,KVP_INSTANCE_ENTRY_LAB *e,const KvpDataV2FrameLab *f,ULONG n,KVP_RX_BATCH_JOB_LAB **out)
{ assert(s && e==&instance && f && n==1 && f[0].length==60); if(rx_prepare_status!=NDIS_STATUS_SUCCESS) return rx_prepare_status; *out=(KVP_RX_BATCH_JOB_LAB *)&device; return NDIS_STATUS_SUCCESS; }
VOID KvpRxBatchSubmit(KVP_RX_BATCH_JOB_LAB *job) { assert(job==(KVP_RX_BATCH_JOB_LAB *)&device && irp_completed); ++jobs_submitted; }
VOID KvpRxBatchDiscard(KVP_RX_BATCH_JOB_LAB *job) { (void)job; assert(0); }
static void expect_invalid_unchanged(ULONG code,UCHAR *buffer,ULONG in,ULONG out)
{
    UCHAR before[512]; ULONG info=99;
    memcpy(before,buffer,sizeof(before));
    assert(issue(IRP_MJ_DEVICE_CONTROL,code,buffer,in,out,&info)==STATUS_INVALID_PARAMETER && info==0);
    assert(memcmp(before,buffer,sizeof(before))==0);
}
static void request_v2(UCHAR *b,int op) { memset(b,0,512); memcpy(b,"KVD2",4); b[4]=2; b[6]=(UCHAR)op; b[8]=1; b[24]=2; put64(b+40,instance.generation); }
int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[512]; ULONG info; unsigned direction;
    resources.tx=(KVP_NDIS_QUEUE *)&device; resources.rx_nbl_pool=&device; resources.initialized=1;
    NdisAllocateSpinLock(&resources.oid.lock); resources.oid.rx_ok=11; resources.oid.statistics.ifInDiscards=7;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&device,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    assert(issue(IRP_MJ_CREATE,0,NULL,0,0,NULL)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KDC2",4); b[4]=2; b[6]=8;
    requestor_allowed=0; assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_CAPS,b,8,32,&info)==STATUS_ACCESS_DENIED && !info);
    requestor_allowed=1;
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_CAPS,b,8,31);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_CAPS,b,8,33);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_CAPS,b,8,0xffffffffu);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_CAPS,b,8,32,&info)==STATUS_SUCCESS && info==32 && b[8]==KVP_DATA_V2_FEATURES && b[12]==64 && b[24]==(UCHAR)KVP_NDIS_QUEUE_CAPACITY && b[25]==(UCHAR)(KVP_NDIS_QUEUE_CAPACITY>>8));
    memset(b,0,sizeof(b)); memcpy(b,"KVB2",4); b[4]=2; put64(b+8,42); put64(b+16,instance.generation);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RECOVER_BIND_TRIAL_LAB,b,24,48,&info)==STATUS_SUCCESS);
    activate_current_ttl(100000000);
    request_v2(b,4);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_STATS,b,64,271);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_STATS,b,64,273);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_STATS,b,64,0xffffffffu);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_STATS,b,64,272,&info)==STATUS_SUCCESS && info==272 && !memcmp(b,"KVS2",4) && b[16+15*8]==4 && b[16+23*8]==11 && b[16+24*8]==7 && b[16+25*8]==0);
    request_v2(b,4); b[24]^=1; assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_STATS,b,64,272,&info)==STATUS_INVALID_PARAMETER && !info);
#if KVP_DATA_V2_FEATURES == 8
    request_v2(b,1); b[48]=1; assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_TX,b,64,512,&info)==STATUS_INVALID_DEVICE_REQUEST);
    request_v2(b,2); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_RX,b,64,16,&info)==STATUS_INVALID_DEVICE_REQUEST);
    request_v2(b,3); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_NOTIFY,b,64,0,&info)==STATUS_INVALID_DEVICE_REQUEST);
#else
    request_v2(b,3); put64(b+56,3); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_NOTIFY,b,64,0,&info)==STATUS_SUCCESS && notify_owned);
    request_v2(b,3); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_NOTIFY,b,64,0,&info)==STATUS_SUCCESS && !notify_owned && notification_release==1);
    request_v2(b,1); b[48]=1; assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_TX,b,64,512,&info)==STATUS_ACCESS_DENIED);
    for(direction=1;direction<=2;direction++) {
        memset(b,0,sizeof(b)); memcpy(b,"KPR1",4); b[4]=1; b[8]=(UCHAR)direction; put64(b+16,42); put64(b+24,instance.generation); put64(b+32,instance.candidate_epoch); b[40]=3;
        assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
        memcpy(b,"KPH1",4); assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB,b,56,0,&info)==STATUS_SUCCESS);
    }
    memset(b,0,sizeof(b)); memcpy(b,"KVL1",4); b[4]=1; put64(b+8,42); put64(b+16,instance.generation); put64(b+24,instance.candidate_epoch); b[32]=3; b[48]=1; b[64]=7; allow_commit=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_READINESS_V1_TRIAL_LAB,b,72,80,&info)==STATUS_SUCCESS);
    request_v2(b,2); b[48]=1; b[52]=64; b[64]=60; b[68]=0x42;
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_RX,b,127,16);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_RX,b,128,15);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_RX,b,128,17);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_RX,b,128,0xffffffffu);
    assert(jobs_submitted==0);
    request_v2(b,1); b[48]=1;
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_TX,b,64,15);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_TX,b,64,KVP_DATA_V2_MAX_REPLY+1);
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_TX,b,64,0xffffffffu);
    assert(tx_queued && tx_pop_calls==0);
    { UCHAR before[512]; memcpy(before,b,sizeof(before));
      assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_TX,b,64,16,&info)==STATUS_BUFFER_TOO_SMALL && !info && tx_effects==0 && tx_queued);
      assert(memcmp(before,b,sizeof(before))==0); }
    request_v2(b,1); b[48]=1; b[24]^=1;
    expect_invalid_unchanged(KVP_IOCTL_DATA_V2_TX,b,64,KVP_DATA_V2_MAX_REPLY);
    assert(tx_queued && tx_pop_calls==1);
    request_v2(b,1); b[48]=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_TX,b,64,KVP_DATA_V2_MAX_REPLY,&info)==STATUS_SUCCESS && info==80 && b[16]==60 && b[20]==0x5a && tx_effects==0);
    rx_prepare_status=NDIS_STATUS_RESOURCES;
    request_v2(b,2); b[48]=1; b[52]=64; b[64]=60; b[68]=0x42;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_RX,b,128,16,&info)==STATUS_DEVICE_BUSY && !info && jobs_submitted==0);
    rx_prepare_status=NDIS_STATUS_NOT_ACCEPTED;
    request_v2(b,2); b[48]=1; b[52]=64; b[64]=60; b[68]=0x42;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_RX,b,128,16,&info)==STATUS_ACCESS_DENIED && !info && jobs_submitted==0);
    rx_prepare_status=NDIS_STATUS_SUCCESS;
    request_v2(b,2); b[48]=1; b[52]=64; b[64]=60; b[68]=0x42; v2_reenter_close=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_DATA_V2_RX,b,128,16,&info)==STATUS_SUCCESS && info==16 && jobs_submitted==1 && !memcmp(b,"KVR2",4));
#endif
    if(file.FsContext) close_file();
    KvpControlDeregisterLab(&control);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS); KvpInstanceRegistryDestroy(&registry); NdisFreeSpinLock(&resources.oid.lock);
    puts("data_v2_control: caps, SID, binding, stats, notification and RX PASS"); return 0;
}
