/* LAB_ONLY: pthread, fake NDIS and fake time. Macro ON only in this test;
 * publication is forced explicitly and does not occur in the real dispatch. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>

typedef struct {
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB file; KVP_SESSION_STATE_LAB state;
    KVP_NDIS_QUEUE *queue; int adapter;
} FIXTURE;
static FIXTURE fixture;
static atomic_int go, revoke_done, cleanup_done, halt_done, drain_done;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
static void setup(FIXTURE *f)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3}; ULONG64 deadline;
    assert(KvpInstanceRegistryInitialize(&f->registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&f->entry);
    assert(KvpInstancePublishWithIdentity(&f->registry,&f->entry,42,&f->adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&f->entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&f->file,&f->registry);
    assert(KvpFileBindingBind(&f->file,42,f->entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&f->state,&f->file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&f->state,id,mac,42,f->entry.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
    f->queue=KvpNdisQueueCreate(); assert(f->queue);
}
static void *publish(void *p)
{
    FIXTURE *f=p; NDIS_STATUS s; while(!atomic_load(&go)) sched_yield();
    s=KvpDataCandidatePublish(&f->state); assert(s==NDIS_STATUS_SUCCESS || s==NDIS_STATUS_NOT_ACCEPTED); return NULL;
}
static void *revoke_race(void *p)
{ FIXTURE *f=p; while(!atomic_load(&go)) sched_yield(); assert(KvpSessionStateRevoke(&f->state)==NDIS_STATUS_SUCCESS); return NULL; }
static void *revoke_and_drain(void *p)
{
    FIXTURE *f=p; assert(KvpSessionStateRevoke(&f->state)==NDIS_STATUS_SUCCESS); atomic_store(&revoke_done,1);
    assert(KvpSessionStateDrainAndPurge(&f->state,f->queue)==NDIS_STATUS_SUCCESS); atomic_store(&drain_done,1); return NULL;
}
static void *cleanup(void *p)
{ FIXTURE *f=p; assert(KvpFileBindingStop(&f->file)==NDIS_STATUS_SUCCESS); atomic_store(&cleanup_done,1); return NULL; }
static void *halt(void *p)
{ FIXTURE *f=p; assert(KvpInstanceWithdrawAndDrain(&f->registry,&f->entry)==NDIS_STATUS_SUCCESS); atomic_store(&halt_done,1); return NULL; }
int main(void)
{
    FIXTURE race={0}; KVP_SESSION_RESERVATION_LAB held,denied; pthread_t a,b,c; UCHAR payload[60]={0x42},out[60];
    NET_BUFFER nb={60,payload,NULL}; ULONG length;
    setup(&race);
    assert(pthread_create(&a,NULL,publish,&race)==0 && pthread_create(&b,NULL,revoke_race,&race)==0);
    atomic_store(&go,1); assert(pthread_join(a,NULL)==0 && pthread_join(b,NULL)==0);
    assert(race.entry.candidate_session==NULL && !KvpDataCandidateTxAcquire(&race.entry,&denied));
    assert(KvpSessionStateDrainAndPurge(&race.state,race.queue)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&race.file)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&race.state); KvpFileBindingDestroy(&race.file);
    assert(KvpInstanceWithdrawAndDrain(&race.registry,&race.entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&race.registry); KvpNdisQueueDestroy(race.queue);

    setup(&fixture);
    assert(!KvpDataCandidateTxAcquire(&fixture.entry,&denied));
    assert(KvpDataCandidatePublish(&fixture.state)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateTxAcquire(&fixture.entry,&held));
    assert(KvpNdisQueuePushNetBuffer(fixture.queue,&nb)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&a,NULL,revoke_and_drain,&fixture)==0);
    while(!atomic_load(&revoke_done)) sched_yield();
    assert(!KvpDataCandidateTxAcquire(&fixture.entry,&denied));
    assert(KvpDataCandidatePublish(&fixture.state)==NDIS_STATUS_NOT_ACCEPTED);
    assert(pthread_create(&b,NULL,cleanup,&fixture)==0 && pthread_create(&c,NULL,halt,&fixture)==0);
    for(;;) {
        int closed,published; NdisAcquireSpinLock(&fixture.file.lock); closed=fixture.file.closed; NdisReleaseSpinLock(&fixture.file.lock);
        NdisAcquireSpinLock(&fixture.registry.lock); published=fixture.entry.published; NdisReleaseSpinLock(&fixture.registry.lock);
        if(closed && !published) break;
        sched_yield();
    }
    assert(!atomic_load(&cleanup_done) && !atomic_load(&halt_done) && !atomic_load(&drain_done));
    KvpDataCandidateTxRelease(&held);
    assert(pthread_join(a,NULL)==0 && pthread_join(b,NULL)==0 && pthread_join(c,NULL)==0);
    assert(atomic_load(&cleanup_done) && atomic_load(&halt_done) && atomic_load(&drain_done));
    /* The old generation cannot be re-acquired after withdrawal, while its
     * test storage is still valid. Never dereference a freed NDIS context. */
    assert(!KvpDataCandidateTxAcquire(&fixture.entry,&denied));
    assert(KvpDataCandidatePublish(&fixture.state)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpNdisQueuePop(fixture.queue,out,sizeof(out),&length)==NDIS_STATUS_FAILURE);
    assert(KvpFileBindingReleaseClaim(&fixture.file)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&fixture.state); KvpFileBindingDestroy(&fixture.file);
    KvpInstanceRegistryDestroy(&fixture.registry); KvpNdisQueueDestroy(fixture.queue);
    puts("LAB_ONLY: publication/revoke concurrents et retention TX pendant cleanup/halt simules"); return 0;
}
