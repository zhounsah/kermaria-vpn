/* LAB_ONLY: extracted unchanged functions, simulated NDIS and pthreads.
 * No assertion is made that Windows invokes Pause reentrantly. */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
typedef void VOID;
typedef unsigned long ULONG;
typedef unsigned char BOOLEAN;
typedef int NDIS_STATUS;
typedef void *NDIS_HANDLE;
typedef int NDIS_PORT_NUMBER;
typedef void *PNDIS_MINIPORT_PAUSE_PARAMETERS;
typedef struct NB { struct NB *next; } NET_BUFFER, *PNET_BUFFER;
typedef struct NBL { PNET_BUFFER first; struct NBL *next; NDIS_STATUS status; } NET_BUFFER_LIST, *PNET_BUFFER_LIST;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { pthread_mutex_t lock; pthread_cond_t cond; int signaled; } KEVENT;
typedef struct { int oid; } RESOURCES;
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle;
    RESOURCES resources;
    NDIS_SPIN_LOCK send_lock;
    KEVENT sends_drained;
    ULONG sends_active;
    BOOLEAN stopping, removed;
} KVP_ADAPTER_CONTEXT;
#define TRUE 1
#define FALSE 0
#define Executive 0
#define KernelMode 0
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_PAUSED 1
#define NDIS_STATUS_NOT_ACCEPTED 2
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1
#define NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL 1
#define IO_NO_INCREMENT 0
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define NET_BUFFER_LIST_NEXT_NBL(p) ((p)->next)
#define NET_BUFFER_LIST_FIRST_NB(p) ((p)->first)
#define NET_BUFFER_NEXT_NB(p) ((p)->next)
#define NET_BUFFER_LIST_STATUS(p) ((p)->status)
static pthread_mutex_t sync_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sync_cond=PTHREAD_COND_INITIALIZER;
static int completion_entered, release_completion, wait_entered, pause_done, mode;
static int late_entered, release_late;
static _Thread_local int late_send;
static atomic_int child_pause_entered;
static void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { assert(pthread_mutex_lock(p)==0); }
static void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { assert(pthread_mutex_unlock(p)==0); }
static void KeClearEvent(KEVENT *event) { assert(pthread_mutex_lock(&event->lock)==0); event->signaled=0; assert(pthread_mutex_unlock(&event->lock)==0); }
static void KeSetEvent(KEVENT *event, int increment, int wait)
{
    (void)increment; (void)wait; assert(pthread_mutex_lock(&event->lock)==0);
    event->signaled=1; assert(pthread_cond_broadcast(&event->cond)==0); assert(pthread_mutex_unlock(&event->lock)==0);
}
static void KeWaitForSingleObject(KEVENT *event, int reason, int mode_arg, int alertable, void *timeout)
{
    (void)reason; (void)mode_arg; (void)alertable; (void)timeout;
    if (mode==1 || mode==2) atomic_store(&child_pause_entered,1);
    else {
        assert(pthread_mutex_lock(&sync_lock)==0); wait_entered=1;
        assert(pthread_cond_broadcast(&sync_cond)==0); assert(pthread_mutex_unlock(&sync_lock)==0);
    }
    assert(pthread_mutex_lock(&event->lock)==0);
    while(!event->signaled) assert(pthread_cond_wait(&event->cond,&event->lock)==0);
    assert(pthread_mutex_unlock(&event->lock)==0);
}
static void KvpNdisRejectSendChain(PNET_BUFFER_LIST list)
{ for(;list;list=list->next) list->status=NDIS_STATUS_PAUSED; }
static void KvpOidRecordTxDiscard(int *oid) { ++*oid; }
static void NdisMSendNetBufferListsComplete(NDIS_HANDLE handle, PNET_BUFFER_LIST list, ULONG flags);
/* Generated from the actual ndis_skeleton.c immediately before compilation. */
#include "adversarial_pause_send_extracted.inc"
static void NdisMSendNetBufferListsComplete(NDIS_HANDLE handle, PNET_BUFFER_LIST list, ULONG flags)
{
    KVP_ADAPTER_CONTEXT *adapter=handle; (void)flags;
    assert(list && list->status==NDIS_STATUS_PAUSED);
    if(mode==1) {
        /* Deliberate scheduler hypothesis: same-thread synchronous reentry. */
        (void)KvpPause(adapter,NULL);
    } else if(mode==2) {
        /* Deliberately injected cross-thread dependency: Complete waits for
         * Pause, while Pause waits for the send. This is not an NDIS claim. */
        assert(pthread_mutex_lock(&sync_lock)==0); completion_entered=1;
        assert(pthread_cond_broadcast(&sync_cond)==0);
        while(!pause_done) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
        assert(pthread_mutex_unlock(&sync_lock)==0);
    } else if (late_send) {
        assert(pthread_mutex_lock(&sync_lock)==0); late_entered=1;
        assert(pthread_cond_broadcast(&sync_cond)==0);
        while(!release_late) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
        assert(pthread_mutex_unlock(&sync_lock)==0);
    } else {
        assert(pthread_mutex_lock(&sync_lock)==0); completion_entered=1;
        assert(pthread_cond_broadcast(&sync_cond)==0);
        while(!release_completion) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
        assert(pthread_mutex_unlock(&sync_lock)==0);
    }
}
static void init_adapter(KVP_ADAPTER_CONTEXT *adapter)
{
    *adapter=(KVP_ADAPTER_CONTEXT){0}; adapter->miniport_handle=adapter;
    assert(pthread_mutex_init(&adapter->send_lock,NULL)==0);
    assert(pthread_mutex_init(&adapter->sends_drained.lock,NULL)==0);
    assert(pthread_cond_init(&adapter->sends_drained.cond,NULL)==0);
    adapter->sends_drained.signaled=1;
}
static void timeout_child(int signal_number)
{ (void)signal_number; _exit(atomic_load(&child_pause_entered) ? 90 : 91); }
static void *send_worker(void *arg)
{
    NET_BUFFER buffer={0}; NET_BUFFER_LIST list={&buffer,NULL,0};
    KvpSend(arg,&list,0,0); return NULL;
}
static void *late_send_worker(void *arg) { late_send=1; return send_worker(arg); }
static void *pause_worker(void *arg)
{
    assert(KvpPause(arg,NULL)==NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&sync_lock)==0); pause_done=1;
    assert(pthread_cond_broadcast(&sync_cond)==0); assert(pthread_mutex_unlock(&sync_lock)==0); return NULL;
}
int main(void)
{
    pid_t child; int status, late_delayed=0; pthread_t sender, pauser, late; KVP_ADAPTER_CONTEXT parent; struct timespec limit;
    /* Bounded child shows whether same-thread reentry returns. SIGALRM exits
     * that process; no real driver, VM or indefinitely blocked worker exists. */
    child=fork(); assert(child>=0);
    if(child==0) {
        KVP_ADAPTER_CONTEXT local; NET_BUFFER buffer={0}; NET_BUFFER_LIST list={&buffer,NULL,0};
        signal(SIGALRM,timeout_child); alarm(1); mode=1; init_adapter(&local);
        KvpSend(&local,&list,0,0); _exit(0);
    }
    assert(waitpid(child,&status,0)==child && WIFEXITED(status));
    assert(WEXITSTATUS(status)==90 || WEXITSTATUS(status)==0);
    if (WEXITSTATUS(status)==90) puts("LAB_ONLY: reentree synchrone simulee bloquee");
    else puts("LAB_ONLY: reentree synchrone simulee terminee");
    child=fork(); assert(child>=0);
    if(child==0) {
        KVP_ADAPTER_CONTEXT local; pthread_t cross_sender, cross_pauser;
        signal(SIGALRM,timeout_child); alarm(1); mode=2; init_adapter(&local);
        assert(pthread_create(&cross_sender,NULL,send_worker,&local)==0);
        assert(pthread_mutex_lock(&sync_lock)==0);
        while(!completion_entered) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
        assert(pthread_mutex_unlock(&sync_lock)==0);
        assert(pthread_create(&cross_pauser,NULL,pause_worker,&local)==0);
        assert(pthread_join(cross_sender,NULL)==0 && pthread_join(cross_pauser,NULL)==0);
        _exit(0);
    }
    assert(waitpid(child,&status,0)==child && WIFEXITED(status));
    assert(WEXITSTATUS(status)==90 || WEXITSTATUS(status)==0);
    if(WEXITSTATUS(status)==90) puts("LAB_ONLY: dependance croisee injectee bloquee");
    else puts("LAB_ONLY: dependance croisee injectee terminee");
    mode=0; init_adapter(&parent);
    assert(pthread_create(&sender,NULL,send_worker,&parent)==0);
    assert(pthread_mutex_lock(&sync_lock)==0);
    while(!completion_entered) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
    assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_create(&pauser,NULL,pause_worker,&parent)==0);
    assert(pthread_mutex_lock(&sync_lock)==0);
    while(!wait_entered) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
    assert(!pause_done); assert(pthread_mutex_unlock(&sync_lock)==0);
    /* Observe whether a rejected late send extends the existing drain. */
    assert(pthread_create(&late,NULL,late_send_worker,&parent)==0);
    assert(pthread_mutex_lock(&sync_lock)==0);
    while(!late_entered) assert(pthread_cond_wait(&sync_cond,&sync_lock)==0);
    release_completion=1; assert(pthread_cond_broadcast(&sync_cond)==0);
    assert(clock_gettime(CLOCK_REALTIME,&limit)==0); limit.tv_sec+=2;
    while(!pause_done) {
        int wait_status=pthread_cond_timedwait(&sync_cond,&sync_lock,&limit);
        if(wait_status==ETIMEDOUT) { late_delayed=1; break; }
        assert(wait_status==0);
    }
    release_late=1; assert(pthread_cond_broadcast(&sync_cond)==0);
    assert(pthread_mutex_unlock(&sync_lock)==0);
    assert(pthread_join(sender,NULL)==0 && pthread_join(pauser,NULL)==0 && pthread_join(late,NULL)==0);
    assert(pause_done && parent.stopping && parent.sends_active==0 && parent.resources.oid==2);
    if(late_delayed) puts("LAB_ONLY: send tardif rejete retarde la pause dans ce modele");
    else puts("LAB_ONLY: send tardif rejete ne retarde pas la pause dans ce modele");
    return 0;
}
