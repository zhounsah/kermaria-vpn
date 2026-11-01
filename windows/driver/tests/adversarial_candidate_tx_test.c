/* LAB_ONLY: extracts KvpSend/KvpPause from the real source; all NDIS, session,
 * resolver and queue operations below are fakes. It cannot validate a driver. */
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
typedef void VOID; typedef unsigned long ULONG; typedef unsigned char BOOLEAN; typedef int NDIS_STATUS;
typedef void *NDIS_HANDLE; typedef int NDIS_PORT_NUMBER; typedef void *PNDIS_MINIPORT_PAUSE_PARAMETERS;
typedef struct NB { struct NB *next; } NET_BUFFER,*PNET_BUFFER;
typedef struct NBL { PNET_BUFFER first; struct NBL *next; NDIS_STATUS status; } NET_BUFFER_LIST,*PNET_BUFFER_LIST;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { pthread_mutex_t lock; pthread_cond_t cond; int signaled; } KEVENT;
typedef struct { int oid; int *tx; } RESOURCES;
typedef int KVP_NDIS_QUEUE;
typedef struct { void *instance; } KVP_SESSION_RESERVATION_LAB;
typedef struct { RESOURCES *resources; NDIS_HANDLE miniport; } KVP_ADAPTER_DATA_VIEW_LAB;
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle; RESOURCES resources; NDIS_SPIN_LOCK send_lock;
    KEVENT sends_drained; ULONG sends_active; BOOLEAN stopping,removed,pause_pending; int instance_entry;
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
static KVP_ADAPTER_CONTEXT adapter;
static int allow, resolve, acquired, released, push_calls, complete_calls, queue_count, queue_limit=1;
static pthread_mutex_t sync_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sync_cond=PTHREAD_COND_INITIALIZER;
static int hold_completion, completion_entered, resume_completion, pause_done, pause_wait_entered;
static int pause_status,pause_completions,stop_calls;
static int reenter_pause;
static volatile sig_atomic_t entered_wait;
static void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { assert(pthread_mutex_lock(p)==0); }
static void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { assert(pthread_mutex_unlock(p)==0); }
static void KeClearEvent(KEVENT *e) { pthread_mutex_lock(&e->lock); e->signaled=0; pthread_mutex_unlock(&e->lock); }
static void KeSetEvent(KEVENT *e,int i,int w) { (void)i;(void)w; pthread_mutex_lock(&e->lock); e->signaled=1; pthread_cond_broadcast(&e->cond); pthread_mutex_unlock(&e->lock); }
static void KeWaitForSingleObject(KEVENT *e,int r,int m,int a,void *t)
{ (void)r;(void)m;(void)a;(void)t; if(reenter_pause) entered_wait=1; pthread_mutex_lock(&sync_lock); pause_wait_entered=1; pthread_cond_broadcast(&sync_cond); pthread_mutex_unlock(&sync_lock); pthread_mutex_lock(&e->lock); while(!e->signaled) pthread_cond_wait(&e->cond,&e->lock); pthread_mutex_unlock(&e->lock); }
static void KvpNdisRejectSendChain(PNET_BUFFER_LIST list) { for(;list;list=list->next) list->status=NDIS_STATUS_PAUSED; }
static void KvpOidRecordTxDiscard(int *oid) { ++*oid; }
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
static BOOLEAN KvpDataCandidateTxAcquire(int *entry,KVP_SESSION_RESERVATION_LAB *reservation)
{ assert(entry==&adapter.instance_entry); ++acquired; if(!allow) return FALSE; reservation->instance=entry; return TRUE; }
static VOID KvpDataCandidateTxRelease(KVP_SESSION_RESERVATION_LAB *reservation) { assert(reservation->instance); ++released; }
static BOOLEAN KvpAdapterCandidateResolve(void *entry,KVP_ADAPTER_DATA_VIEW_LAB *view)
{ assert(entry==&adapter.instance_entry); if(!resolve) return FALSE; view->resources=&adapter.resources; view->miniport=adapter.miniport_handle; return TRUE; }
static NDIS_STATUS KvpNdisQueuePushNbl(int *queue,PNET_BUFFER_LIST list)
{ assert(queue && list); ++push_calls; if(queue_count>=queue_limit) return NDIS_STATUS_RESOURCES; ++queue_count; return NDIS_STATUS_SUCCESS; }
static VOID KvpNdisQueueClear(int *queue) { assert(queue); queue_count=0; }
static VOID KvpDataCandidateStopByInstance(int *entry) { assert(entry==&adapter.instance_entry); ++stop_calls; }
static VOID NdisMPauseComplete(NDIS_HANDLE handle) { assert(handle==&adapter); ++pause_completions; }
#endif
static void NdisMSendNetBufferListsComplete(NDIS_HANDLE handle,PNET_BUFFER_LIST list,ULONG flags);
#include "adversarial_candidate_tx_extracted.inc"
static void NdisMSendNetBufferListsComplete(NDIS_HANDLE handle,PNET_BUFFER_LIST list,ULONG flags)
{
    assert(handle==&adapter && list && flags==0); ++complete_calls;
    if(reenter_pause) { assert(KvpPause(&adapter,NULL)==NDIS_STATUS_PENDING); return; }
    pthread_mutex_lock(&sync_lock); if(hold_completion) {
        completion_entered=1; pthread_cond_broadcast(&sync_cond);
        while(!resume_completion) pthread_cond_wait(&sync_cond,&sync_lock);
    } pthread_mutex_unlock(&sync_lock);
}
static void *send_thread(void *p) { KvpSend(&adapter,p,0,0); return NULL; }
static void *pause_thread(void *p) { (void)p; pause_status=KvpPause(&adapter,NULL); pthread_mutex_lock(&sync_lock); pause_done=1; pthread_cond_broadcast(&sync_cond); pthread_mutex_unlock(&sync_lock); return NULL; }
static void alarm_child(int signal_number) { (void)signal_number; _exit(entered_wait ? 90 : 91); }
int main(void)
{
    int queue; NET_BUFFER b1={0},b2={0}; NET_BUFFER_LIST second={&b2,NULL,0},first={&b1,&second,0};
    pthread_t send,pause; pid_t child; int status;
    memset(&adapter,0,sizeof(adapter)); adapter.miniport_handle=&adapter; adapter.resources.tx=&queue;
    pthread_mutex_init(&adapter.send_lock,NULL); pthread_mutex_init(&adapter.sends_drained.lock,NULL);
    pthread_cond_init(&adapter.sends_drained.cond,NULL); adapter.sends_drained.signaled=1;
    allow=resolve=1; KvpSend(&adapter,&first,0,0);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    assert(first.status==NDIS_STATUS_SUCCESS && second.status==NDIS_STATUS_RESOURCES);
    assert(acquired==1 && released==1 && push_calls==2 && queue_count==1 && adapter.resources.oid==1);
    queue_count=0; resolve=0; KvpSend(&adapter,&first,0,0);
    assert(first.status==NDIS_STATUS_PAUSED && second.status==NDIS_STATUS_PAUSED && push_calls==2 && released==2);
    resolve=1; allow=0; KvpSend(&adapter,&first,0,0);
    assert(first.status==NDIS_STATUS_PAUSED && second.status==NDIS_STATUS_PAUSED && push_calls==2 && released==2);
    allow=1; queue_count=0; hold_completion=1;
    /* Hypothetical NDIS same-thread reentry, isolated in a bounded child.
     * It does not establish whether real NDIS can produce this call chain. */
    child=fork(); assert(child>=0);
    if(child==0) { signal(SIGALRM,alarm_child); alarm(1); reenter_pause=1; KvpSend(&adapter,&first,0,0); assert(pause_completions==1); _exit(0); }
    assert(waitpid(child,&status,0)==child && WIFEXITED(status));
    assert(WEXITSTATUS(status)==0);
    puts("LAB_ONLY: reentree Pause candidate simulee, completion unique");
    assert(pthread_create(&send,NULL,send_thread,&first)==0);
    pthread_mutex_lock(&sync_lock); while(!completion_entered) pthread_cond_wait(&sync_cond,&sync_lock); pthread_mutex_unlock(&sync_lock);
    assert(acquired==4 && released==3);
    assert(pthread_create(&pause,NULL,pause_thread,NULL)==0);
    pthread_mutex_lock(&sync_lock); while(!pause_done) pthread_cond_wait(&sync_cond,&sync_lock);
    assert(pause_status==NDIS_STATUS_PENDING && pause_completions==0 && released==3);
    resume_completion=1; pthread_cond_broadcast(&sync_cond); pthread_mutex_unlock(&sync_lock);
    assert(pthread_join(send,NULL)==0 && pthread_join(pause,NULL)==0);
    assert(released==3 && pause_done && pause_completions==1 && stop_calls==1 && queue_count==0);
    puts("LAB_ONLY: candidat TX simule, saturation, refus et Pause drainee");
#else
    (void)queue_count;(void)queue_limit;(void)acquired;(void)released;(void)push_calls;(void)send;(void)pause;(void)child;(void)status;(void)pause_completions;(void)stop_calls;
    assert(first.status==NDIS_STATUS_PAUSED && second.status==NDIS_STATUS_PAUSED && complete_calls==1 && adapter.resources.oid==2);
    assert(acquired==0 && released==0 && push_calls==0 && queue_count==0);
    puts("LAB_ONLY: build sans macro rejette toute la chaine TX");
#endif
    return 0;
}
