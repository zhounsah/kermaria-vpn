/* LAB_ONLY: extracted KvpSend/Pause + actual queue code compiled against fake
 * NDIS. This models a staged copy; it cannot validate real NDIS ordering. */
#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
typedef int NDIS_PORT_NUMBER; typedef void *PNDIS_MINIPORT_PAUSE_PARAMETERS;
typedef unsigned char BOOLEAN;
#define TRUE 1
typedef struct { pthread_mutex_t lock; pthread_cond_t cond; int signaled; } KEVENT;
typedef struct { int oid; KVP_NDIS_QUEUE *tx; } RESOURCES;
typedef struct { void *instance; } KVP_SESSION_RESERVATION_LAB;
typedef struct { RESOURCES *resources; NDIS_HANDLE miniport; } KVP_ADAPTER_DATA_VIEW_LAB;
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle; RESOURCES resources; NDIS_SPIN_LOCK send_lock; KEVENT sends_drained;
    ULONG sends_active; int stopping,removed,pause_pending,instance_entry;
} KVP_ADAPTER_CONTEXT;
#define Executive 0
#define KernelMode 0
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1
#define NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL 1
#define IO_NO_INCREMENT 0
#define UNREFERENCED_PARAMETER(x) ((void)(x))
static KVP_ADAPTER_CONTEXT adapter;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static int staging, resume, indications, complete_calls, reservations;
static void KeClearEvent(KEVENT *e) { pthread_mutex_lock(&e->lock); e->signaled=0; pthread_mutex_unlock(&e->lock); }
static void KeSetEvent(KEVENT *e,int i,int w) { (void)i;(void)w; pthread_mutex_lock(&e->lock); e->signaled=1; pthread_cond_broadcast(&e->cond); pthread_mutex_unlock(&e->lock); }
static void KeWaitForSingleObject(KEVENT *e,int r,int m,int a,void *t)
{ (void)r;(void)m;(void)a;(void)t; pthread_mutex_lock(&e->lock); while(!e->signaled) pthread_cond_wait(&e->cond,&e->lock); pthread_mutex_unlock(&e->lock); }
static void KvpNdisRejectSendChain(PNET_BUFFER_LIST p) { for(;p;p=p->next) p->status=NDIS_STATUS_PAUSED; }
static void KvpOidRecordTxDiscard(int *oid) { ++*oid; }
static BOOLEAN KvpDataCandidateTxAcquire(int *entry,KVP_SESSION_RESERVATION_LAB *reservation)
{ assert(entry==&adapter.instance_entry); reservation->instance=entry; ++reservations; return 1; }
static void KvpDataCandidateTxRelease(KVP_SESSION_RESERVATION_LAB *reservation) { assert(reservation->instance && reservations==1); --reservations; }
static BOOLEAN KvpAdapterCandidateResolve(void *entry,KVP_ADAPTER_DATA_VIEW_LAB *view)
{ assert(entry==&adapter.instance_entry); view->resources=&adapter.resources; view->miniport=adapter.miniport_handle; return 1; }
static void KvpDataCandidateStopByInstance(int *entry) { assert(entry==&adapter.instance_entry); }
static void NdisMPauseComplete(NDIS_HANDLE handle) { assert(handle==&adapter && adapter.resources.tx->count==0); ++complete_calls; }
static void NdisMSendNetBufferListsComplete(NDIS_HANDLE handle,PNET_BUFFER_LIST list,ULONG flags)
{ assert(handle==&adapter && list && flags==0 && reservations==0); ++indications; }
void kvp_test_before_get_data(PNET_BUFFER buffer)
{
    assert(buffer); assert(pthread_mutex_lock(&lock)==0); staging=1; assert(pthread_cond_broadcast(&cond)==0);
    while(!resume) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
}
#include "adversarial_candidate_tx_extracted.inc"
static void *send_worker(void *p) { KvpSend(&adapter,p,0,0); return NULL; }
int main(void)
{
    UCHAR frame[60]={0x42}; NET_BUFFER buffer={60,frame,NULL}; NET_BUFFER_LIST list={.first=&buffer}; pthread_t send;
    memset(&adapter,0,sizeof(adapter)); adapter.miniport_handle=&adapter; adapter.resources.tx=KvpNdisQueueCreate(); assert(adapter.resources.tx);
    NdisAllocateSpinLock(&adapter.send_lock); pthread_mutex_init(&adapter.sends_drained.lock,NULL);
    pthread_cond_init(&adapter.sends_drained.cond,NULL); adapter.sends_drained.signaled=1;
    assert(pthread_create(&send,NULL,send_worker,&list)==0);
    assert(pthread_mutex_lock(&lock)==0); while(!staging) assert(pthread_cond_wait(&cond,&lock)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(KvpPause(&adapter,NULL)==NDIS_STATUS_PENDING && complete_calls==0);
    assert(pthread_mutex_lock(&lock)==0); resume=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(send,NULL)==0 && indications==1 && complete_calls==1 && reservations==0);
    assert(adapter.resources.tx->count==0 && adapter.resources.tx->staging==0);
    KvpNdisQueueDestroy(adapter.resources.tx); NdisFreeSpinLock(&adapter.send_lock);
    puts("LAB_ONLY: copie TX suspendue pendant Pause, file vide avant completion simulee"); return 0;
}
