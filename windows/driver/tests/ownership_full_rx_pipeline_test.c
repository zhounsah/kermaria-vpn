/* LAB_ONLY: actual control/worker/session/retirement, fake NDIS and adapter.
 * Inclusion reuses the existing control fixture; its fake worker is renamed. */
#define KvpRxWorkerSubmit KvpUnusedPretendWorkerSubmit
#define KvpTestComplete KvpFixtureComplete
#define KvpRxIndicateCopy KvpFixtureIndicateCopy
#define KvpOidRecordRxSuccess KvpFixtureRecordRxSuccess
#define main KvpEarlierFixtureMain
#include "security_candidate_data_test.c"
#undef main
#undef KvpRxWorkerSubmit
#undef KvpTestComplete
#undef KvpRxIndicateCopy
#undef KvpOidRecordRxSuccess

static int detached_work, defer_work;
static int completion_returned;
static NDIS_IO_WORKITEM_FUNCTION *pending_routine;
static PVOID pending_context;
static NDIS_HANDLE pending_item;

VOID KvpTestComplete(PIRP irp)
{
    completion_returned=0;
    KvpFixtureComplete(irp);
    completion_returned=1; /* after all simulated reentrant CLEANUP/CLOSE */
}
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter,NDIS_HANDLE pool,const UCHAR *frame,ULONG len)
{
    assert(completion_returned);
    return KvpFixtureIndicateCopy(adapter,pool,frame,len);
}
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state,const UCHAR dst[6],ULONG len)
{ assert(state==&resources.oid && dst && len==60 && effects>0); ++rx_success; }

NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE handle)
{ assert(handle==&device); return malloc(1); }
VOID NdisFreeIoWorkItem(NDIS_HANDLE item) { free(item); }
VOID NdisQueueIoWorkItem(NDIS_HANDLE item, NDIS_IO_WORKITEM_FUNCTION *routine, PVOID context)
{
    assert(irp_completed);
    if (defer_work) { assert(!pending_item); pending_item=item; pending_routine=routine; pending_context=context; }
    else routine(context,item); /* May free context before this call returns. */
}
BOOLEAN KvpAdapterCandidateWorkAcquire(KVP_INSTANCE_ENTRY_LAB *entry,KVP_ADAPTER_WORK_REF_LAB *ref)
{
    assert(entry==&instance && ref && !ref->adapter);
    ++detached_work; ref->owner_address=ref; ref->adapter=&device;
    ref->resources=&resources; ref->miniport=&device; return TRUE;
}
NDIS_STATUS KvpAdapterCandidateWorkFinish(KVP_ADAPTER_WORK_REF_LAB *ref,KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{
    assert(ref && ref->owner_address==ref && detached_work>0);
    --detached_work; memset(ref,0,sizeof(*ref));
    if (mode==2 && !detached_work) { ticket->owner_address=ticket; ticket->miniport=&device; }
    return NDIS_STATUS_SUCCESS;
}
VOID KvpOidRecordRxDiscard(KVP_OID_STATE *state) { assert(state==&resources.oid); }

int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[128]; ULONG info;
    resources.tx=(KVP_NDIS_QUEUE*)&device; resources.rx_nbl_pool=&device;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&device,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    start();
    /* Actual control->worker function, simulated synchronous NDIS scheduler. */
    frame(b,1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_SUCCESS);
    assert(info==0 && effects==1 && rx_success==1 && detached_work==0);
    frame(b,0); queued=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,128,&info)==STATUS_SUCCESS);
    assert(info==60 && !queued && tx_success==1);
    /* Fake pause starts in the fake indication, but real worker completes it. */
    mode=2; frame(b,1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_SUCCESS);
    assert(effects==2 && completions==1 && detached_work==0);
    close_file();
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    /* Fake cleanup and close reenter during IRP completion: no worker starts. */
    start(); mode=0; frame(b,1); reenter_cleanup=1;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_SUCCESS);
    assert(!file.FsContext && !reenter_cleanup && effects==2 && detached_work==0);
    /* Queued worker owns independent references after file close. */
    start(); defer_work=1; frame(b,1);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,&info)==STATUS_SUCCESS);
    assert(pending_item && detached_work==1);
    close_file(); assert(!file.FsContext);
    pending_routine(pending_context,pending_item); pending_item=NULL;
    assert(detached_work==0 && effects==2);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: actual RX_PUSH/control/worker, fake NDIS, reentrant close and deferred callback");
    return 0;
}
