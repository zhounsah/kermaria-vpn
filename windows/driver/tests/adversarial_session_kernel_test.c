/* LAB_ONLY: deterministic scheduling with pthread, fake NDIS and fake time.
 * This is not a real NDIS callback, signed admission or Windows IOCTL test. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static KVP_FILE_BINDING_LAB file;
static KVP_SESSION_STATE_LAB state;
static KVP_FILE_BINDING_LAB *hook_file = &file;
static KVP_SESSION_STATE_LAB *test_state = &state;
static KVP_NDIS_QUEUE *queue;
static atomic_uint_fast64_t now_ticks;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static _Thread_local int target_thread, file_lock_count;
static int hook_nth = 2;
static int staged, resume, drain_started, drain_done;
static NDIS_STATUS reserve_status;
static NDIS_STATUS activation_status;
static KVP_SESSION_RESERVATION_LAB reservation;
static UCHAR activation_id[16] = {1}, activation_mac[6] = {2,0,0,0,0,1}, activation_org[16] = {2}, activation_nonce[16] = {3};
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=1; return atomic_load(&now_ticks); }
void KvpAdversarialSessionBeforeLock(NDIS_SPIN_LOCK *candidate)
{
    if (!target_thread || candidate != &hook_file->lock || ++file_lock_count != hook_nth) return;
    assert(pthread_mutex_lock(&lock) == 0); staged = 1;
    assert(pthread_cond_broadcast(&cond) == 0);
    while (!resume) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
}
static void *activate_worker(void *unused)
{
    ULONG64 deadline = 99; (void)unused; target_thread = 1; file_lock_count = 0;
    activation_status = KvpSessionStateActivate(test_state, activation_id, activation_mac, 42,
        entry.generation, activation_org, activation_nonce, KVP_LEASE_MIN_TICKS, &deadline);
    assert(deadline == 0); return NULL;
}
static void *reserve_worker(void *unused)
{
    (void)unused; target_thread = 1; file_lock_count = 0;
    reserve_status = KvpSessionStateReserve(test_state, &reservation); return NULL;
}
static void *drain_worker(void *unused)
{
    (void)unused;
    assert(pthread_mutex_lock(&lock) == 0); drain_started = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0);
    assert(KvpSessionStateDrainAndPurge(&state, queue) == NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0); drain_done = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0); return NULL;
}
int main(void)
{
    UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1}, org[16] = {2}, nonce[16] = {3};
    UCHAR frame[60] = {0x42}, output[60]; NET_BUFFER buffer = {60, frame, NULL};
    KVP_SESSION_RESERVATION_LAB admitted; ULONG64 deadline, updated; ULONG length;
    KVP_FILE_BINDING_LAB next_file, activation_file; KVP_SESSION_STATE_LAB next_state, activation_state;
    pthread_t reserving, draining; int adapter;
    assert(KvpInstanceRegistryInitialize(&registry, 1) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry, &entry, 42, &adapter, id, mac) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file, &registry);
    assert(KvpFileBindingBind(&file, 42, entry.generation) == NDIS_STATUS_SUCCESS);
    queue = KvpNdisQueueCreate(); assert(queue);
    assert(KvpSessionStateInitialize(&state, &file) == NDIS_STATUS_SUCCESS);
    atomic_store(&now_ticks, 100);
    assert(KvpSessionStateActivate(&state, id, mac, 42, entry.generation, org, nonce,
        KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    atomic_store(&now_ticks, deadline - 1);
    assert(pthread_create(&reserving, NULL, reserve_worker, NULL) == 0);
    assert(pthread_mutex_lock(&lock) == 0);
    while (!staged) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    /* Renewal wins after the observation and before Reserve's second sample. */
    assert(KvpSessionStateRenew(&state, nonce, deadline, KVP_LEASE_MIN_TICKS, &updated) == NDIS_STATUS_SUCCESS);
    assert(updated > deadline);
    atomic_store(&now_ticks, deadline);
    assert(pthread_mutex_lock(&lock) == 0); resume = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0);
    assert(pthread_join(reserving, NULL) == 0 && reserve_status == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateReserve(&state, &admitted) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePushNetBuffer(queue, &buffer) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateRevoke(&state) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateReserve(&state, &reservation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(pthread_create(&draining, NULL, drain_worker, NULL) == 0);
    assert(pthread_mutex_lock(&lock) == 0);
    while (!drain_started) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(!drain_done); assert(pthread_mutex_unlock(&lock) == 0);
    /* A producer already reserved may finish; it must not survive the purge. */
    assert(KvpNdisQueuePushNetBuffer(queue, &buffer) == NDIS_STATUS_SUCCESS);
    KvpSessionStateRelease(&admitted);
    assert(pthread_join(draining, NULL) == 0 && drain_done);
    assert(KvpNdisQueuePop(queue, output, sizeof(output), &length) == NDIS_STATUS_FAILURE);
    assert(KvpSessionStateDrainAndPurge(&state, queue) == NDIS_STATUS_NOT_ACCEPTED);
    KvpSessionStateDestroy(&state);
    assert(KvpFileBindingClose(&file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file);
    /* A separate session expires after its initial observation but before
     * the second sample at reservation. No permit must be returned. */
    KvpFileBindingInitialize(&next_file, &registry);
    assert(KvpFileBindingBind(&next_file, 42, entry.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&next_state, &next_file) == NDIS_STATUS_SUCCESS);
    atomic_store(&now_ticks, 1000);
    assert(KvpSessionStateActivate(&next_state, id, mac, 42, entry.generation, org, nonce,
        KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    hook_file = &next_file; test_state = &next_state; staged = resume = 0;
    atomic_store(&now_ticks, deadline - 1);
    assert(pthread_create(&reserving, NULL, reserve_worker, NULL) == 0);
    assert(pthread_mutex_lock(&lock) == 0);
    while (!staged) assert(pthread_cond_wait(&cond, &lock) == 0);
    atomic_store(&now_ticks, deadline); resume = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0);
    assert(pthread_join(reserving, NULL) == 0 && reserve_status == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateReserve(&next_state, &reservation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateDrainAndPurge(&next_state, queue) == NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&next_state);
    assert(KvpFileBindingClose(&next_file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&next_file);
    /* An ACTIVATE that already entered cannot resurrect a concurrently revoked
     * session after its file lookup resumes. */
    KvpFileBindingInitialize(&activation_file, &registry);
    assert(KvpFileBindingBind(&activation_file, 42, entry.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&activation_state, &activation_file) == NDIS_STATUS_SUCCESS);
    hook_file = &activation_file; test_state = &activation_state; hook_nth = 1; staged = resume = 0;
    assert(pthread_create(&reserving, NULL, activate_worker, NULL) == 0);
    assert(pthread_mutex_lock(&lock) == 0);
    while (!staged) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    assert(KvpSessionStateRevoke(&activation_state) == NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0); resume = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0);
    assert(pthread_join(reserving, NULL) == 0 && activation_status == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateReserve(&activation_state, &reservation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateDrainAndPurge(&activation_state, queue) == NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&activation_state);
    assert(KvpFileBindingClose(&activation_file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&activation_file);
    assert(KvpInstanceWithdrawAndDrain(&registry, &entry) == NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry); KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: renouvellement entre observation et reservation ; purge apres drainage simulee"); return 0;
}
