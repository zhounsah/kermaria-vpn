/* LAB_ONLY: candidate Stop with pthread/NDIS doubles, no kernel execution. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>

static int test_irql;
int KeGetCurrentIrql(void) { return test_irql; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc = 0; return 100; }

int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB instance;
    KVP_FILE_BINDING_LAB file, paused_file;
    KVP_SESSION_STATE_LAB session;
    KVP_SESSION_RESERVATION_LAB held, denied;
    KVP_SESSION_SNAPSHOT_LAB snapshot;
    KVP_NDIS_QUEUE *queue;
    UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1}, org[16] = {2}, nonce[16] = {3};
    ULONG64 deadline; int adapter;
    assert(KvpInstanceRegistryInitialize(&registry, 1) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry, &instance, 42, &adapter, id, mac) == NDIS_STATUS_SUCCESS);
    /* The adapter starts paused; no candidate claim may be created yet. */
    KvpFileBindingInitialize(&paused_file, &registry);
    assert(KvpFileBindingBind(&paused_file, 42, instance.generation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&paused_file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&paused_file);
    assert(KvpDataCandidateResumeByInstance(&instance) == NDIS_STATUS_SUCCESS);
    /* A claim made before Pause cannot associate even after a later Restart. */
    KvpFileBindingInitialize(&paused_file, &registry);
    assert(KvpFileBindingBind(&paused_file, 42, instance.generation) == NDIS_STATUS_SUCCESS);
    KvpDataCandidateStopByInstance(&instance);
    assert(KvpDataCandidateResumeByInstance(&instance) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session, &paused_file) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&paused_file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&paused_file);
    KvpFileBindingInitialize(&file, &registry);
    assert(KvpFileBindingBind(&file, 42, instance.generation) == NDIS_STATUS_SUCCESS);
    test_irql = DISPATCH_LEVEL;
    assert(KvpSessionStateInitialize(&session, &file) == NDIS_STATUS_INVALID_DATA);
    test_irql = PASSIVE_LEVEL;
    assert(KvpSessionStateInitialize(&session, &file) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session, id, mac, 42, instance.generation, org, nonce,
                                   KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&session) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateTxAcquire(&instance, &held));
    /* Stop must not wait for this very stack's reservation. */
    KvpDataCandidateStopByInstance(&instance);
    KvpDataCandidateStopByInstance(&instance);
    assert(!KvpDataCandidateTxAcquire(&instance, &denied));
    assert(KvpSessionLeaseInspect(&session.lease, &snapshot) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpDataCandidatePublish(&session) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpDataCandidateResumeByInstance(&instance) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&session) == NDIS_STATUS_NOT_ACCEPTED);
    KvpDataCandidateTxRelease(&held);
    queue = KvpNdisQueueCreate(); assert(queue);
    assert(KvpSessionStateDrainAndPurge(&session, queue) == NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&session);
    assert(KvpFileBindingClose(&file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file);
    /* Exhaustion never wraps to an older epoch or reopens this instance. */
    NdisAcquireSpinLock(&registry.lock);
    instance.candidate_epoch = ~(ULONG64)0; /* test-only injection */
    NdisReleaseSpinLock(&registry.lock);
    KvpDataCandidateStopByInstance(&instance);
    assert(KvpDataCandidateResumeByInstance(&instance) == NDIS_STATUS_NOT_ACCEPTED);
    KvpFileBindingInitialize(&paused_file, &registry);
    assert(KvpFileBindingBind(&paused_file, 42, instance.generation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&paused_file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&paused_file);
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance) == NDIS_STATUS_SUCCESS);
    KvpNdisQueueDestroy(queue); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: Stop scelle sans attendre sa propre reservation; reprise exige une nouvelle session");
    return 0;
}
