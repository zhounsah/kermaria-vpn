/* LAB_ONLY: candidate epoch counterexample with pthread/NDIS doubles.
 * No staging ticket or data path is connected; no actual frame is leaked. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc = 0; return 100; }

int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB instance;
    KVP_FILE_BINDING_LAB a, b;
    ULONG64 generation, first_epoch, second_epoch;
    UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1};
    int adapter;
    assert(KvpInstanceRegistryInitialize(&registry, 1) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry, &instance, 42, &adapter, id, mac) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance) == NDIS_STATUS_SUCCESS);
    generation = instance.generation;
    KvpFileBindingInitialize(&a, &registry);
    KvpFileBindingInitialize(&b, &registry);
    assert(KvpFileBindingBind(&a, 42, generation) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingBind(&b, 42, generation) == NDIS_STATUS_NOT_ACCEPTED);
    NdisAcquireSpinLock(&registry.lock);
    first_epoch = instance.candidate_claim_epoch;
    assert(first_epoch != 0 && instance.claimant == &a);
    NdisReleaseSpinLock(&registry.lock);
    assert(KvpFileBindingClose(&a) == NDIS_STATUS_SUCCESS);
    /* A failed BIND is intentionally one-shot; a new file represents B. */
    assert(KvpFileBindingClose(&b) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&b);
    KvpFileBindingInitialize(&b, &registry);
    assert(KvpFileBindingBind(&b, 42, generation) == NDIS_STATUS_SUCCESS);
    NdisAcquireSpinLock(&registry.lock);
    second_epoch = instance.candidate_claim_epoch;
    assert(instance.claimant == &b && instance.generation == generation);
    NdisReleaseSpinLock(&registry.lock);
    /* A hypothetical detached ticket holding only (LUID, generation,
     * candidate_claim_epoch) cannot distinguish A from B without Pause. */
    assert(first_epoch == second_epoch);
    assert(KvpFileBindingClose(&b) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&a); KvpFileBindingDestroy(&b);
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance) == NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: meme epoque Pause pour deux claims distinctes; aucun effet RX actif");
    return 0;
}
