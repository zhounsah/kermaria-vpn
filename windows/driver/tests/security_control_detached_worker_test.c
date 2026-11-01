/* LAB_ONLY: actual control and retirement code, fake IRP/NDIS scheduler.
 * A worker reservation is simulated; no work item or frame is indicated. */
#define main kvp_existing_purge_test_main
#include "adversarial_candidate_purge_ioctl_test.c"
#undef main
#include "kvp_rx_retirement_lab.h"

int main(void)
{
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, bind[24]={0};
    FILE_OBJECT blocked={0}, after={0}, final={0}, successor={0};
    KVP_RX_RETIREMENT_LAB *owner;
    KVP_RX_RETIREMENT_WORKER_TICKET worker={0};
    int adapter, before_close, before_release;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    start(&file_a,3);
    NdisAcquireSpinLock(&registry.lock);
    owner=(KVP_RX_RETIREMENT_LAB *)instance.claimant;
    assert(owner && instance.candidate_session!=NULL);
    NdisReleaseSpinLock(&registry.lock);
    assert(KvpRxRetirementWorkerAcquire(owner,&worker)==NDIS_STATUS_SUCCESS);
    assert(issue(&file_a,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(owner)==KVP_RX_RETIRE_SEALED);
    NdisAcquireSpinLock(&registry.lock); assert(instance.claimant==owner); NdisReleaseSpinLock(&registry.lock);
    before_close=atomic_load(&frees);
    assert(issue(&file_a,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS && !file_a.FsContext);
    /* File context freed, detached owner still held by the worker ticket. */
    assert(atomic_load(&frees)==before_close+1);
    assert(KvpRxRetirementPhase(owner)==KVP_RX_RETIRE_SEALED);
    assert(issue(&blocked,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
    memcpy(bind,"KVB1",4); bind[4]=1; write64(bind+8,42); write64(bind+16,instance.generation);
    assert(issue(&blocked,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,bind,24,0)==STATUS_ACCESS_DENIED);
    assert(issue(&blocked,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&blocked,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    before_release=atomic_load(&frees);
    /* The finalizer may free owner during Release: never dereference it after. */
    assert(KvpRxRetirementWorkerRelease(owner,&worker)==NDIS_STATUS_SUCCESS);
    assert(atomic_load(&frees)==before_release+1);
    NdisAcquireSpinLock(&registry.lock); assert(instance.claimant==NULL); NdisReleaseSpinLock(&registry.lock);
    start(&after,4);
    NdisAcquireSpinLock(&registry.lock);
    owner=(KVP_RX_RETIREMENT_LAB *)instance.claimant;
    NdisReleaseSpinLock(&registry.lock);
    memset(&worker,0,sizeof(worker));
    assert(KvpRxRetirementWorkerAcquire(owner,&worker)==NDIS_STATUS_SUCCESS);
    {
        UCHAR revoke[24]={0}; memcpy(revoke,"KVX1",4); revoke[4]=1; revoke[8]=4;
        assert(issue(&after,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,
            revoke,24,0)==STATUS_DEVICE_BUSY);
    }
    assert(KvpRxRetirementPhase(owner)==KVP_RX_RETIRE_SEALED);
    assert(issue(&after,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&after,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerRelease(owner,&worker)==NDIS_STATUS_SUCCESS);
    start(&final,5);
    NdisAcquireSpinLock(&registry.lock); owner=(KVP_RX_RETIREMENT_LAB *)instance.claimant; NdisReleaseSpinLock(&registry.lock);
    memset(&worker,0,sizeof(worker));
    assert(KvpRxRetirementWorkerAcquire(owner,&worker)==NDIS_STATUS_SUCCESS);
    {
        UCHAR revoke[24]={0}; memcpy(revoke,"KVX1",4); revoke[4]=1; revoke[8]=5;
        assert(issue(&final,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0)==STATUS_DEVICE_BUSY);
        revoke[8]=6;
        assert(issue(&final,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0)==STATUS_ACCESS_DENIED);
        revoke[8]=5; before_release=atomic_load(&frees);
        assert(KvpRxRetirementWorkerRelease(owner,&worker)==NDIS_STATUS_SUCCESS);
        assert(atomic_load(&frees)==before_release && KvpRxRetirementPhase(owner)==KVP_RX_RETIRE_DONE);
        assert(issue(&final,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0)==STATUS_SUCCESS);
        assert(issue(&final,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0)==STATUS_SUCCESS);
        revoke[8]=6;
        assert(issue(&final,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0)==STATUS_ACCESS_DENIED);
    }
    /* Once A's worker released its claim, B may activate before A closes.
     * A's delayed cleanup/close must not detach B or purge B's queue. */
    start(&successor,6);
    atomic_store(&queued,1);
    assert(issue(&final,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&final,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(atomic_load(&queued)==1);
    NdisAcquireSpinLock(&registry.lock);
    assert(instance.candidate_owner==&((TEST_FILE *)successor.FsContext)->session &&
           instance.candidate_session==&((TEST_FILE *)successor.FsContext)->session);
    NdisReleaseSpinLock(&registry.lock);
    assert(issue(&successor,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&successor,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    assert(atomic_load(&allocations)==atomic_load(&frees));
    puts("LAB_ONLY: CLOSE detache fichier, dernier worker libere claim et owner; NDIS simule");
    return 0;
}
