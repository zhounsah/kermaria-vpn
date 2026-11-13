/* LAB_ONLY: atomic opaque-claim handoff under a fake NDIS registry lock.
 * No FILE_OBJECT, NDIS callback, Halt or real deferred retirement is tested. */
#include "kvp_instance_registry_lab.h"
#include "kvp_session_state_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>

/* This fixture exercises claim transfer only; no live lease may admit data. */
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease, const KVP_INSTANCE_ENTRY_LAB *instance)
{ (void)lease; (void)instance; return 0; }

static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static int adapter, old_owner, first_owner, second_owner, contender;
static KVP_SESSION_STATE_LAB active_session;
static atomic_int start;
static NDIS_STATUS results[2];
static ULONG64 race_generations[2];

static void *transfer_race(void *argument)
{
    int index = *(int *)argument;
    PVOID target = index == 0 ? (PVOID)&first_owner : (PVOID)&second_owner;
    while (!atomic_load(&start)) { }
    results[index] = KvpInstanceTransferClaimForRetirement(&registry, 42,
        entry.generation, &old_owner, target, &race_generations[index]);
    return NULL;
}

static void *withdraw_while_pinned(void *unused)
{
    (void)unused;
    assert(KvpInstanceWithdrawAndDrain(&registry, &entry) == NDIS_STATUS_SUCCESS);
    return NULL;
}

int main(void)
{
    UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1};
    KVP_INSTANCE_ENTRY_LAB *pin;
    pthread_t a, b;
    int first = 0, second = 1;
    ULONG64 retirement_generation = 123;
    assert(KvpInstanceRegistryInitialize(&registry, 10) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    NdisAllocateSpinLock(&active_session.lock);
    active_session.phase = KVP_SESSION_ACTIVE;
    assert(KvpInstancePublishWithIdentity(&registry, &entry, 42, &adapter, id, mac) == NDIS_STATUS_SUCCESS);
    /* Fake Restart only to exercise the registry primitive; no NDIS state. */
    entry.candidate_paused = 0;
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &old_owner) == NDIS_STATUS_SUCCESS);
    retirement_generation = 123;
    assert(KvpInstanceTransferClaimForRetirement(&registry, 42, entry.generation,
        &old_owner, &old_owner, &retirement_generation) == NDIS_STATUS_INVALID_DATA &&
        retirement_generation == 0);
    assert(KvpInstanceTransferClaimForRetirement(&registry, 42, entry.generation + 1,
        &old_owner, &first_owner, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED &&
        retirement_generation == 0);
    entry.candidate_session = &old_owner;
    assert(KvpInstanceTransferClaimForRetirement(&registry, 42, entry.generation,
        &old_owner, &first_owner, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED &&
        retirement_generation == 0);
    entry.candidate_session = NULL;
    entry.candidate_owner = &old_owner;
    assert(KvpInstanceTransferClaimForRetirement(&registry, 42, entry.generation,
        &old_owner, &first_owner, &retirement_generation) == NDIS_STATUS_SUCCESS &&
        retirement_generation == 10);
    assert(entry.claimant == &first_owner && entry.candidate_owner == NULL &&
        entry.candidate_claim_epoch == 0);
    assert(KvpInstanceAcquireClaim(&registry, 42, entry.generation, &old_owner) == NULL);
    pin = KvpInstanceAcquireClaim(&registry, 42, entry.generation, &first_owner);
    assert(pin == &entry);
    KvpInstanceRelease(pin);
    assert(KvpInstanceAcquireClaimGeneration(&registry, 42, entry.generation,
        &first_owner, retirement_generation - 1) == NULL);
    pin = KvpInstanceAcquireClaimGeneration(&registry, 42, entry.generation,
        &first_owner, retirement_generation);
    assert(pin == &entry); KvpInstanceRelease(pin);
    KvpInstanceReleaseClaim(&registry, 42, entry.generation, &old_owner);
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &contender) == NDIS_STATUS_NOT_ACCEPTED);
    KvpInstanceReleaseClaim(&registry, 42, entry.generation, &first_owner);
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &old_owner) == NDIS_STATUS_SUCCESS);
    entry.candidate_owner = &active_session;
    assert(KvpInstanceTransferActiveClaim(&registry, 42, entry.generation,
        &old_owner, &first_owner, &old_owner, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED);
    entry.candidate_session = &active_session;
    assert(KvpInstanceTransferActiveClaim(&registry, 42, entry.generation,
        &old_owner, &first_owner, &active_session, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED);
    entry.candidate_session = NULL;
    entry.candidate_paused = 1;
    assert(KvpInstanceTransferActiveClaim(&registry, 42, entry.generation,
        &old_owner, &first_owner, &active_session, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED);
    entry.candidate_paused = 0;
    active_session.phase = KVP_SESSION_REVOKED;
    assert(KvpInstanceTransferActiveClaim(&registry, 42, entry.generation,
        &old_owner, &first_owner, &active_session, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED);
    active_session.phase = KVP_SESSION_ACTIVE;
    assert(KvpInstanceTransferActiveClaim(&registry, 42, entry.generation,
        &old_owner, &first_owner, &active_session, &retirement_generation) == NDIS_STATUS_SUCCESS &&
        retirement_generation == 11);
    assert(entry.claimant == &first_owner && entry.candidate_owner == &active_session &&
        entry.candidate_session == NULL && entry.candidate_claim_epoch == entry.candidate_epoch);
    assert(KvpInstanceAcquireClaim(&registry, 42, entry.generation, &old_owner) == NULL);
    pin = KvpInstanceAcquireClaim(&registry, 42, entry.generation, &first_owner);
    assert(pin == &entry); KvpInstanceRelease(pin);
    assert(KvpInstanceAcquireClaimGeneration(&registry, 42, entry.generation,
        &first_owner, retirement_generation - 1) == NULL);
    pin = KvpInstanceAcquireClaimGeneration(&registry, 42, entry.generation,
        &first_owner, retirement_generation);
    assert(pin == &entry); KvpInstanceRelease(pin);
    KvpInstanceReleaseClaim(&registry, 42, entry.generation, &first_owner);
    entry.candidate_owner = NULL;
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &old_owner) == NDIS_STATUS_SUCCESS);
    assert(pthread_create(&a, NULL, transfer_race, &first) == 0);
    assert(pthread_create(&b, NULL, transfer_race, &second) == 0);
    atomic_store(&start, 1);
    assert(pthread_join(a, NULL) == 0 && pthread_join(b, NULL) == 0);
    assert((results[0] == NDIS_STATUS_SUCCESS) != (results[1] == NDIS_STATUS_SUCCESS));
    assert(race_generations[results[0] == NDIS_STATUS_SUCCESS ? 0 : 1] == 12 &&
        race_generations[results[0] == NDIS_STATUS_SUCCESS ? 1 : 0] == 0);
    assert(entry.claimant == (results[0] == NDIS_STATUS_SUCCESS ?
        (PVOID)&first_owner : (PVOID)&second_owner));
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &contender) == NDIS_STATUS_NOT_ACCEPTED);
    KvpInstanceReleaseClaim(&registry, 42, entry.generation, entry.claimant);
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &contender) == NDIS_STATUS_SUCCESS);
    KvpInstanceReleaseClaim(&registry, 42, entry.generation, &contender);
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &old_owner) == NDIS_STATUS_SUCCESS);
    registry.next_retirement_generation = ~(ULONG64)0;
    assert(KvpInstanceTransferClaimForRetirement(&registry, 42, entry.generation,
        &old_owner, &first_owner, &retirement_generation) == NDIS_STATUS_SUCCESS &&
        retirement_generation == ~(ULONG64)0);
    KvpInstanceReleaseClaim(&registry, 42, entry.generation, &first_owner);
    assert(KvpInstanceClaim(&registry, 42, entry.generation, &old_owner) == NDIS_STATUS_SUCCESS);
    retirement_generation = 123;
    assert(KvpInstanceTransferClaimForRetirement(&registry, 42, entry.generation,
        &old_owner, &second_owner, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED &&
        retirement_generation == 0 && entry.claimant == &old_owner);
    pin = KvpInstanceAcquireClaim(&registry, 42, entry.generation, &old_owner);
    assert(pin == &entry);
    assert(pthread_create(&a, NULL, withdraw_while_pinned, NULL) == 0);
    for (;;) {
        int published;
        NdisAcquireSpinLock(&registry.lock);
        published = entry.published;
        NdisReleaseSpinLock(&registry.lock);
        if (!published) break;
        sched_yield();
    }
    assert(KvpInstanceTransferClaimForRetirement(&registry, 42, entry.generation,
        &old_owner, &first_owner, &retirement_generation) == NDIS_STATUS_NOT_ACCEPTED);
    KvpInstanceRelease(pin);
    assert(pthread_join(a, NULL) == 0);
    KvpInstanceRegistryDestroy(&registry);
    NdisFreeSpinLock(&active_session.lock);
    puts("LAB_ONLY: transfert atomique refuse session publiee, ancien owner et second transfert");
    return 0;
}
