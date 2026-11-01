/* LAB_ONLY counterexample. This intentionally inserts/pops using test-only
 * calls; the actual driver resolver is hard-deny and transfers no frames.
 * --require-isolation returns 2 while the control-only revoke leaves A's
 * queued frame available to B. It is not a production exploit claim. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc = 0; return 100; }

static void start(KVP_FILE_BINDING_LAB *file, KVP_SESSION_STATE_LAB *session,
                  KVP_INSTANCE_REGISTRY_LAB *registry, KVP_INSTANCE_ENTRY_LAB *instance,
                  const UCHAR id[16], const UCHAR mac[6], UCHAR nonce_byte)
{
    UCHAR org[16] = {2}, nonce[16] = {0}; ULONG64 deadline;
    nonce[0] = nonce_byte;
    KvpFileBindingInitialize(file, registry);
    assert(KvpFileBindingBind(file, 42, instance->generation) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(session, file) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(session, id, mac, 42, instance->generation, org, nonce,
                                   KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    /* Test-only manual publication: production has no live caller. */
    assert(KvpDataCandidatePublish(session) == NDIS_STATUS_SUCCESS);
}
static void finish(KVP_FILE_BINDING_LAB *file, KVP_SESSION_STATE_LAB *session,
                   KVP_NDIS_QUEUE *queue, int purge)
{
    assert(KvpSessionStateRevoke(session) == NDIS_STATUS_SUCCESS);
    assert((purge ? KvpSessionStateDrainAndPurge(session, queue) :
                    KvpSessionStateDrainControlOnly(session)) == NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(session);
    assert(KvpFileBindingClose(file) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(file);
}
int main(int argc, char **argv)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB instance;
    KVP_FILE_BINDING_LAB file_a, file_b; KVP_SESSION_STATE_LAB session_a, session_b;
    KVP_SESSION_RESERVATION_LAB reservation;
    KVP_NDIS_QUEUE *queue; UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1};
    UCHAR frame[60] = {0}, output[1518] = {0}; NET_BUFFER nb = {sizeof(frame),frame,NULL};
    ULONG length = 0; int adapter, stale;
    assert(KvpInstanceRegistryInitialize(&registry, 1) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry, &instance, 42, &adapter, id, mac) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance) == NDIS_STATUS_SUCCESS);
    queue = KvpNdisQueueCreate(); assert(queue);
    start(&file_a, &session_a, &registry, &instance, id, mac, 3);
    assert(KvpDataCandidateTxAcquire(&instance, &reservation));
    frame[0] = 0xff; frame[6] = 2; frame[11] = 1; frame[12] = 8; frame[13] = 6;
    assert(KvpNdisQueuePushNetBuffer(queue, &nb) == NDIS_STATUS_SUCCESS);
    KvpDataCandidateTxRelease(&reservation);
    /* This is the currently wired control-only drain. It is not sufficient
     * if a future TX producer is allowed to populate the shared queue. */
    finish(&file_a, &session_a, queue, 0);
    start(&file_b, &session_b, &registry, &instance, id, mac, 4);
    assert(KvpDataCandidateTxAcquire(&instance, &reservation));
    stale = KvpNdisQueuePop(queue, output, sizeof(output), &length) == NDIS_STATUS_SUCCESS &&
            length == sizeof(frame) && memcmp(output, frame, sizeof(frame)) == 0;
    KvpDataCandidateTxRelease(&reservation);
    finish(&file_b, &session_b, queue, 1);
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance) == NDIS_STATUS_SUCCESS);
    KvpNdisQueueDestroy(queue); KvpInstanceRegistryDestroy(&registry);
    if (stale) puts("LAB_ONLY: contre-exemple simule, trame A subsiste apres drain controle seul et atteint B");
    else puts("LAB_ONLY: aucune trame A observee par B dans ce banc");
    return stale && argc == 2 && strcmp(argv[1], "--require-isolation") == 0 ? 2 : 0;
}
