#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
static ULONG64 now_ticks=100;
static KVP_SESSION_STATE_LAB session;
static KVP_NDIS_QUEUE *queue;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static int drained;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=now_ticks; return now_ticks; }
static void *drain(void *unused)
{
    (void)unused;
    assert(KvpSessionStateDrainAndPurge(&session,queue)==NDIS_STATUS_SUCCESS);
    pthread_mutex_lock(&lock); drained=1; pthread_mutex_unlock(&lock);
    return NULL;
}
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB instance;
    KVP_FILE_BINDING_LAB file, file2;
    KVP_SESSION_STATE_LAB expiry_session;
    KVP_SESSION_RESERVATION_LAB first, second, denied;
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, org[16]={2}, nonce[16]={3}, frame[60]={0};
    NET_BUFFER nb={sizeof(frame),frame,NULL};
    ULONG64 deadline; int adapter;
    pthread_t thread;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,instance.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&file)==NDIS_STATUS_SUCCESS);
    queue=KvpNdisQueueCreate(); assert(queue);
    assert(KvpSessionStateActivate(&session,id,mac,42,instance.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateReserve(&session,&first)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateReserve(&session,&second)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePushNetBuffer(queue,&nb)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateRevoke(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateReserve(&session,&denied)==NDIS_STATUS_NOT_ACCEPTED);
    assert(pthread_create(&thread,NULL,drain,NULL)==0);
    for (;;) {
        int started;
        NdisAcquireSpinLock(&session.lock); started=session.drain_started; NdisReleaseSpinLock(&session.lock);
        if (started) break;
        sched_yield();
    }
    pthread_mutex_lock(&lock); assert(!drained); pthread_mutex_unlock(&lock);
    assert(queue->count==1);
    KvpSessionStateRelease(&first);
    pthread_mutex_lock(&lock); assert(!drained); pthread_mutex_unlock(&lock);
    KvpSessionStateRelease(&second);
    assert(pthread_join(thread,NULL)==0 && drained && queue->count==0);
    assert(KvpSessionStateDrainAndPurge(&session,queue)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateReserve(&session,&denied)==NDIS_STATUS_NOT_ACCEPTED);
    KvpSessionStateDestroy(&session);
    assert(KvpFileBindingClose(&file)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file);
    KvpFileBindingInitialize(&file2,&registry);
    assert(KvpFileBindingBind(&file2,42,instance.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&expiry_session,&file2)==NDIS_STATUS_SUCCESS);
    now_ticks=200;
    assert(KvpSessionStateActivate(&expiry_session,id,mac,42,instance.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    now_ticks=deadline;
    assert(KvpSessionStateReserve(&expiry_session,&denied)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateDrainAndPurge(&expiry_session,queue)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&expiry_session);
    assert(KvpFileBindingClose(&file2)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file2); KvpInstanceRegistryDestroy(&registry); KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: session revoke denies new reservations; drain waits and purges"); return 0;
}
