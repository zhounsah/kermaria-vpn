/* LAB_ONLY: actual candidate control/binding/session with NDIS doubles.
 * This demonstrates an availability race, not a packet leak. */
#define main kvp_existing_purge_test_main
#include "adversarial_candidate_purge_ioctl_test.c"
#undef main

int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},bind[24]={0};
    FILE_OBJECT b={0}, c={0}, after={0};
    int adapter;
    TEST_FILE *old;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    start(&file_a,3); old=(TEST_FILE *)file_a.FsContext; (void)old;
    assert(issue(&file_a,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    NdisAcquireSpinLock(&registry.lock);
#ifdef EXPECT_FIXED
    assert(instance.claimant==NULL && instance.candidate_owner==NULL);
#else
    assert(instance.claimant==NULL && instance.candidate_owner==&old->session);
#endif
    NdisReleaseSpinLock(&registry.lock);
    assert(issue(&b,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
    memcpy(bind,"KVB1",4); bind[4]=1; write64(bind+8,42); write64(bind+16,instance.generation);
#ifdef EXPECT_FIXED
    assert(issue(&b,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,bind,24,0)==STATUS_SUCCESS);
#else
    assert(issue(&b,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,bind,24,0)==STATUS_ACCESS_DENIED);
#endif
    NdisAcquireSpinLock(&registry.lock);
    assert(instance.claimant==&((TEST_FILE *)b.FsContext)->binding);
#ifdef EXPECT_FIXED
    assert(instance.candidate_owner==&((TEST_FILE *)b.FsContext)->session);
#else
    assert(instance.candidate_owner==&old->session);
#endif
    NdisReleaseSpinLock(&registry.lock);
#ifdef EXPECT_FIXED
    {
        UCHAR activate[88]={0}; memcpy(activate,"KVA1",4); activate[4]=1;
        write64(activate+8,42); write64(activate+16,instance.generation);
        activate[24]=1; activate[40]=2; activate[45]=1; activate[48]=2; activate[64]=4;
        write64(activate+80,10000000);
        assert(issue(&b,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,activate,88,16)==STATUS_SUCCESS);
    }
#endif
    assert(issue(&file_a,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
#ifdef EXPECT_FIXED
    NdisAcquireSpinLock(&registry.lock);
    assert(instance.candidate_owner==&((TEST_FILE *)b.FsContext)->session &&
           instance.candidate_session==&((TEST_FILE *)b.FsContext)->session);
    NdisReleaseSpinLock(&registry.lock);
#endif
    assert(issue(&c,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&c,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,bind,24,0)==STATUS_ACCESS_DENIED);
    assert(issue(&c,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&c,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&b,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&b,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    start(&after,4);
    assert(issue(&after,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&after,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    assert(atomic_load(&allocations)==atomic_load(&frees));
#ifdef EXPECT_FIXED
    puts("LAB_ONLY: B peut se lier apres CLEANUP A sans attendre CLOSE; aucune donnee");
#else
    puts("LAB_ONLY: ancien owner A bloque B apres CLEANUP et avant CLOSE; aucune donnee");
#endif
    return 0;
}
