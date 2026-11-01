/* LAB_ONLY: actual extracted candidate functions; all NDIS, admission and
 * PnP events below are doubles. The model does not prove Windows semantics. */
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
typedef void VOID; typedef unsigned long ULONG; typedef unsigned char BOOLEAN; typedef int NDIS_STATUS;
typedef void *NDIS_HANDLE; typedef int NDIS_PORT_NUMBER; typedef void *PNDIS_MINIPORT_PAUSE_PARAMETERS;
typedef void *PNDIS_MINIPORT_RESTART_PARAMETERS;
typedef struct { int DevicePnPEvent; } NET_DEVICE_PNP_EVENT,*PNET_DEVICE_PNP_EVENT;
#define NdisDevicePnPEventSurpriseRemoved 1
typedef struct NB { struct NB *next; } NET_BUFFER,*PNET_BUFFER;
typedef struct NBL { PNET_BUFFER first; struct NBL *next; NDIS_STATUS status; } NET_BUFFER_LIST,*PNET_BUFFER_LIST;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { pthread_mutex_t lock; pthread_cond_t cond; int signaled; } KEVENT;
typedef struct { int oid; int *tx; } RESOURCES; typedef int KVP_NDIS_QUEUE;
typedef struct { void *instance; } KVP_SESSION_RESERVATION_LAB;
typedef struct { RESOURCES *resources; NDIS_HANDLE miniport; } KVP_ADAPTER_DATA_VIEW_LAB;
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle; RESOURCES resources; NDIS_SPIN_LOCK send_lock; KEVENT sends_drained;
    ULONG sends_active; BOOLEAN stopping,removed,pause_pending; int instance_entry;
} KVP_ADAPTER_CONTEXT;
#define TRUE 1
#define FALSE 0
#define Executive 0
#define KernelMode 0
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_PAUSED 1
#define NDIS_STATUS_NOT_ACCEPTED 2
#define NDIS_STATUS_RESOURCES 3
#define NDIS_STATUS_INVALID_LENGTH 4
#define NDIS_STATUS_FAILURE 5
#define NDIS_STATUS_PENDING 6
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1
#define NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL 1
#define IO_NO_INCREMENT 0
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define NET_BUFFER_LIST_NEXT_NBL(p) ((p)->next)
#define NET_BUFFER_LIST_FIRST_NB(p) ((p)->first)
#define NET_BUFFER_NEXT_NB(p) ((p)->next)
#define NET_BUFFER_LIST_STATUS(p) ((p)->status)
#define NdisZeroMemory(p,n) memset((p),0,(n))
static KVP_ADAPTER_CONTEXT *adapter;
static pthread_mutex_t sync_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sync_cond=PTHREAD_COND_INITIALIZER;
static pthread_mutex_t queue_lock=PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int in_pause,reservation_held;
static int hold_send, send_entered, resume_send, pause_before_return, resume_pause, hook_enabled;
static int hold_stop, stop_entered, resume_stop;
static atomic_int references, completions, freed_adapter, send_callback_entered;
static int inject_pause, inject_drain, free_on_send, pause_status, resume_result, remove_on_resume, stop_calls;
static volatile sig_atomic_t drain_wait_entered;
static void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { assert(pthread_mutex_lock(p)==0); }
static void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p)
{
    int should_pause=in_pause && hook_enabled && p==&adapter->send_lock && adapter->pause_pending;
    assert(pthread_mutex_unlock(p)==0);
    if(should_pause) {
        assert(pthread_mutex_lock(&sync_lock)==0); pause_before_return=1;
        assert(pthread_cond_broadcast(&sync_cond)==0);
        while(!resume_pause) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
        assert(pthread_mutex_unlock(&sync_lock)==0);
    }
}
static void KeClearEvent(KEVENT *e) { pthread_mutex_lock(&e->lock); e->signaled=0; pthread_mutex_unlock(&e->lock); }
static void KeSetEvent(KEVENT *e,int i,int w) { (void)i;(void)w; pthread_mutex_lock(&e->lock); e->signaled=1; pthread_cond_broadcast(&e->cond); pthread_mutex_unlock(&e->lock); }
static void KeWaitForSingleObject(KEVENT *e,int r,int m,int a,void *t)
{ (void)r;(void)m;(void)a;(void)t; if(inject_drain) drain_wait_entered=1; pthread_mutex_lock(&e->lock); while(!e->signaled) pthread_cond_wait(&e->cond,&e->lock); pthread_mutex_unlock(&e->lock); }
static void KvpNdisRejectSendChain(PNET_BUFFER_LIST p) { for(;p;p=p->next) p->status=NDIS_STATUS_PAUSED; }
static void KvpOidRecordTxDiscard(int *p) { ++*p; }
static BOOLEAN KvpDataCandidateTxAcquire(int *entry,KVP_SESSION_RESERVATION_LAB *r)
{ assert(entry==&adapter->instance_entry && !reservation_held); r->instance=entry; reservation_held=1; atomic_fetch_add(&references,1); return TRUE; }
static VOID KvpDataCandidateTxRelease(KVP_SESSION_RESERVATION_LAB *r)
{ assert(r->instance && reservation_held && atomic_fetch_sub(&references,1)>0); reservation_held=0; }
static BOOLEAN KvpAdapterCandidateResolve(void *entry,KVP_ADAPTER_DATA_VIEW_LAB *view)
{ assert(entry==&adapter->instance_entry); view->resources=&adapter->resources; view->miniport=adapter->miniport_handle; return TRUE; }
static NDIS_STATUS KvpNdisQueuePushNbl(int *queue,PNET_BUFFER_LIST list) { assert(queue && list); pthread_mutex_lock(&queue_lock); ++*queue; pthread_mutex_unlock(&queue_lock); return NDIS_STATUS_SUCCESS; }
static VOID KvpNdisQueueClear(int *queue) { assert(queue); pthread_mutex_lock(&queue_lock); *queue=0; pthread_mutex_unlock(&queue_lock); }
static VOID KvpDataCandidateStopByInstance(int *entry)
{
    assert(entry==&adapter->instance_entry); ++stop_calls;
    assert(pthread_mutex_lock(&sync_lock)==0);
    if(hold_stop) { stop_entered=1; assert(pthread_cond_broadcast(&sync_cond)==0); while(!resume_stop) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0); }
    assert(pthread_mutex_unlock(&sync_lock)==0);
}
static NDIS_STATUS KvpDataCandidateResumeByInstance(int *entry)
{ assert(entry==&adapter->instance_entry); if(remove_on_resume) adapter->removed=TRUE; return resume_result; }
static VOID NdisMPauseComplete(NDIS_HANDLE handle);
static VOID NdisMSendNetBufferListsComplete(NDIS_HANDLE handle,PNET_BUFFER_LIST list,ULONG flags);
#include "adversarial_candidate_tx_extracted.inc"
static VOID NdisMPauseComplete(NDIS_HANDLE handle)
{
    KVP_ADAPTER_CONTEXT *victim=handle;
    assert(victim==adapter && *victim->resources.tx==0 && atomic_load(&references)==0);
    assert(atomic_fetch_add(&completions,1)==0);
    /* Simulate a reentrant Halt freeing all adapter storage inside completion. */
    free(victim->resources.tx); free(victim); atomic_store(&freed_adapter,1);
}
static VOID NdisMSendNetBufferListsComplete(NDIS_HANDLE handle,PNET_BUFFER_LIST list,ULONG flags)
{
    assert(handle==adapter && list && flags==0 && !reservation_held);
    atomic_store(&send_callback_entered,1);
    if(inject_drain) { KvpDrainSends(handle); return; }
    if(inject_pause) { assert(KvpPause(handle,NULL)==NDIS_STATUS_PENDING); return; }
    if(free_on_send) {
        KVP_ADAPTER_CONTEXT *victim=handle;
        /* Model reentrant Halt after a rejected late send is completed. */
        free(victim->resources.tx); free(victim); atomic_store(&freed_adapter,1); return;
    }
    assert(pthread_mutex_lock(&sync_lock)==0);
    if(hold_send) { ++send_entered; assert(pthread_cond_broadcast(&sync_cond)==0); while(!resume_send) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0); }
    assert(pthread_mutex_unlock(&sync_lock)==0);
}
static void make_adapter(void)
{
    adapter=calloc(1,sizeof(*adapter)); assert(adapter); adapter->resources.tx=calloc(1,sizeof(int)); assert(adapter->resources.tx);
    adapter->miniport_handle=adapter; pthread_mutex_init(&adapter->send_lock,NULL);
    pthread_mutex_init(&adapter->sends_drained.lock,NULL); pthread_cond_init(&adapter->sends_drained.cond,NULL);
    adapter->sends_drained.signaled=1; atomic_store(&references,0); atomic_store(&completions,0); atomic_store(&freed_adapter,0);
}
static void *send_worker(void *unused)
{ NET_BUFFER b={0}; NET_BUFFER_LIST list={&b,NULL,0}; (void)unused; KvpSend(adapter,&list,0,0); return NULL; }
static void *pause_worker(void *arg)
{ KVP_ADAPTER_CONTEXT *value=arg; in_pause=1; pause_status=KvpPause(value,NULL); return NULL; }
static void child_timeout(int sig) { (void)sig; _exit(drain_wait_entered ? 90 : 91); }
int main(void)
{
    NET_BUFFER b={0}; NET_BUFFER_LIST list={&b,NULL,0}; pthread_t send,pause,send2; pid_t child; int child_status;
    /* Hypothetical same-stack Halt drain from SendComplete; child watchdog
     * prevents an indefinite wait. Real NDIS reentrancy is not established. */
    child=fork(); assert(child>=0);
    if(child==0) { signal(SIGALRM,child_timeout); alarm(1); make_adapter(); inject_drain=1; KvpSend(adapter,&list,0,0); _exit(0); }
    assert(waitpid(child,&child_status,0)==child && WIFEXITED(child_status));
    assert(WEXITSTATUS(child_status)==90 || WEXITSTATUS(child_status)==0);
    if(WEXITSTATUS(child_status)==90) puts("LAB_ONLY: Halt/drain reentrant fictif bloque pendant SendComplete");
    /* Idle Pause is synchronous and must not also signal async completion. */
    make_adapter(); *adapter->resources.tx=42;
    assert(KvpPause(adapter,NULL)==NDIS_STATUS_SUCCESS);
    assert(*adapter->resources.tx==0 && atomic_load(&completions)==0);
    free(adapter->resources.tx); free(adapter);
    /* Direct synthetic reentrant Pause and Halt: no access after completion. */
    make_adapter(); inject_pause=1; KvpSend(adapter,&list,0,0);
    assert(atomic_load(&send_callback_entered) && atomic_load(&completions)==1 && atomic_load(&freed_adapter));
    inject_pause=0;
    /* Force PENDING to be decided, then suspend just before returning it.
     * Last send completes and fake Halt frees the context before that return. */
    make_adapter(); hold_send=hook_enabled=1;
    assert(pthread_create(&send,NULL,send_worker,NULL)==0);
    assert(pthread_mutex_lock(&sync_lock)==0); while(!send_entered) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_create(&pause,NULL,pause_worker,adapter)==0);
    assert(pthread_mutex_lock(&sync_lock)==0); while(!pause_before_return) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
    resume_send=1; assert(pthread_cond_broadcast(&sync_cond)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_join(send,NULL)==0 && atomic_load(&freed_adapter) && atomic_load(&completions)==1);
    assert(pthread_mutex_lock(&sync_lock)==0); resume_pause=1; assert(pthread_cond_broadcast(&sync_cond)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_join(pause,NULL)==0 && pause_status==NDIS_STATUS_PENDING);
    /* Two outstanding sends return concurrently; only the final release may
     * complete Pause and the callback frees the adapter. */
    make_adapter(); hook_enabled=0; hold_send=1; send_entered=resume_send=0;
    assert(pthread_create(&send,NULL,send_worker,NULL)==0 && pthread_create(&send2,NULL,send_worker,NULL)==0);
    assert(pthread_mutex_lock(&sync_lock)==0); while(send_entered!=2) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(KvpPause(adapter,NULL)==NDIS_STATUS_PENDING && atomic_load(&completions)==0);
    assert(pthread_mutex_lock(&sync_lock)==0); resume_send=1; assert(pthread_cond_broadcast(&sync_cond)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_join(send,NULL)==0 && pthread_join(send2,NULL)==0 && atomic_load(&completions)==1 && atomic_load(&freed_adapter));
    /* The last send drains while Pause is still in StopByInstance. The
     * sentinel prevents premature async completion; Pause returns SUCCESS. */
    make_adapter(); hook_enabled=0; hold_send=hold_stop=1; send_entered=resume_send=stop_entered=resume_stop=0;
    assert(pthread_create(&send,NULL,send_worker,NULL)==0);
    assert(pthread_mutex_lock(&sync_lock)==0); while(!send_entered) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_create(&pause,NULL,pause_worker,adapter)==0);
    assert(pthread_mutex_lock(&sync_lock)==0); while(!stop_entered) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
    resume_send=1; assert(pthread_cond_broadcast(&sync_cond)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_join(send,NULL)==0 && atomic_load(&completions)==0 && !atomic_load(&freed_adapter));
    assert(pthread_mutex_lock(&sync_lock)==0); resume_stop=1; assert(pthread_cond_broadcast(&sync_cond)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_join(pause,NULL)==0 && pause_status==NDIS_STATUS_SUCCESS && atomic_load(&completions)==0 && *adapter->resources.tx==0);
    free(adapter->resources.tx); free(adapter); hold_stop=0;
    /* A late send is rejected while stopped; its completion may reenter Halt.
     * ASan checks that the send path touches no freed adapter afterward. */
    make_adapter(); adapter->stopping=TRUE; free_on_send=1; hold_send=0;
    KvpSend(adapter,&list,0,0); assert(atomic_load(&freed_adapter));
    /* Restart failure keeps admission stopped; surprise removal during the
     * resume callback closes the barrier again before returning FAILURE. */
    make_adapter(); adapter->stopping=TRUE; resume_result=NDIS_STATUS_FAILURE;
    assert(KvpRestart(adapter,NULL)==NDIS_STATUS_FAILURE && adapter->stopping);
    resume_result=NDIS_STATUS_SUCCESS; remove_on_resume=1; stop_calls=0;
    assert(KvpRestart(adapter,NULL)==NDIS_STATUS_FAILURE && adapter->stopping && stop_calls==1);
    adapter->removed=FALSE; remove_on_resume=0;
    assert(KvpRestart(adapter,NULL)==NDIS_STATUS_SUCCESS && !adapter->stopping);
    {
        NET_DEVICE_PNP_EVENT event={NdisDevicePnPEventSurpriseRemoved};
        int before_stop=stop_calls;
        KvpDevicePnpEvent(adapter,&event);
        assert(adapter->removed && adapter->stopping && stop_calls==before_stop+1);
        assert(KvpRestart(adapter,NULL)==NDIS_STATUS_FAILURE && adapter->stopping);
    }
    free(adapter->resources.tx); free(adapter);
    puts("LAB_ONLY: Pause reentrante et completion avant retour simulees, contexte libere sous ASan"); return 0;
}
