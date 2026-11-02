/* LAB_ONLY actual extracted Pause/work functions; synthetic NDIS scheduler. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef void VOID; typedef void *PVOID, *NDIS_HANDLE;
typedef uint32_t ULONG; typedef unsigned char BOOLEAN; typedef int NDIS_STATUS;
typedef void *PNDIS_MINIPORT_PAUSE_PARAMETERS;
typedef struct { int unused; } NDIS_SPIN_LOCK, KEVENT, KVP_NDIS_QUEUE;
typedef struct { KVP_NDIS_QUEUE *tx; } RESOURCES;
typedef struct { PVOID owner_address, adapter, resources; NDIS_HANDLE miniport; } KVP_ADAPTER_WORK_REF_LAB;
typedef struct { PVOID owner_address; NDIS_HANDLE miniport; } KVP_ADAPTER_PAUSE_TICKET_LAB;
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle; RESOURCES resources; NDIS_SPIN_LOCK send_lock; KEVENT sends_drained;
    ULONG sends_active; BOOLEAN stopping, pause_pending; int instance_entry, trial_link_owner;
    KVP_ADAPTER_WORK_REF_LAB trial_pause_ref;
    NDIS_HANDLE trial_pause_workitem, trial_pause_miniport;
} KVP_ADAPTER_CONTEXT;
typedef VOID NDIS_IO_WORKITEM_FUNCTION(PVOID,NDIS_HANDLE);
#define _Use_decl_annotations_
#define DISPATCH_LEVEL 2
#define IO_NO_INCREMENT 0
#define FALSE 0
#define TRUE 1
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_PENDING 1
#define NDIS_STATUS_INVALID_DATA 2
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define NdisZeroMemory(p,n) memset((p),0,(n))
static int gate_pending, queue_clear, pause_complete, freed_item;
static VOID (*gate_callback)(PVOID); static PVOID gate_context;
static NDIS_IO_WORKITEM_FUNCTION *queued_callback; static PVOID queued_context; static NDIS_HANDLE queued_item;
static void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { (void)p; }
static void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { (void)p; }
static void KeClearEvent(KEVENT *p) { (void)p; }
static void KeSetEvent(KEVENT *p,int i,int w) { (void)p;(void)i;(void)w; }
static int KeGetCurrentIrql(void) { return 0; }
static void KvpNdisQueueClear(KVP_NDIS_QUEUE *q) { assert(q); ++queue_clear; }
static void KvpDataCandidateStopByInstance(int *p) { assert(p); }
static int KvpLinkOwnerTrialBeginPause(int *p,VOID (*fn)(PVOID),PVOID context)
{ assert(p); if(gate_pending==2) { fn(context); return 1; } if(gate_pending) { gate_callback=fn; gate_context=context; return 1; } return 0; }
static void NdisFreeIoWorkItem(NDIS_HANDLE h) { assert(h); ++freed_item; }
static void NdisMPauseComplete(NDIS_HANDLE h) { assert(h && !pause_complete); ++pause_complete; }
static void NdisQueueIoWorkItem(NDIS_HANDLE h,NDIS_IO_WORKITEM_FUNCTION *fn,PVOID context)
{ assert(h && !queued_callback); queued_item=h; queued_callback=fn; queued_context=context; }
#include "trial_pause_link_extracted.inc"
static void init(KVP_ADAPTER_CONTEXT *a,KVP_NDIS_QUEUE *q)
{ memset(a,0,sizeof(*a)); a->miniport_handle=a; a->resources.tx=q; a->trial_pause_workitem=q; }
static void finish_link(void) { VOID (*fn)(PVOID)=gate_callback; PVOID p=gate_context; gate_callback=NULL; fn(p); }
int main(void)
{
    KVP_ADAPTER_CONTEXT a; KVP_NDIS_QUEUE q; KVP_ADAPTER_WORK_REF_LAB send; KVP_ADAPTER_PAUSE_TICKET_LAB ticket={0};
    init(&a,&q); gate_pending=0; assert(KvpPause(&a,NULL)==NDIS_STATUS_SUCCESS);
    assert(!pause_complete && !a.sends_active && queue_clear==1);
    init(&a,&q); queue_clear=0; gate_pending=2;
    assert(KvpPause(&a,NULL)==NDIS_STATUS_SUCCESS);
    assert(!pause_complete && !a.sends_active && queue_clear==1 && !queued_callback);
    init(&a,&q); queue_clear=0; gate_pending=1;
    assert(KvpPause(&a,NULL)==NDIS_STATUS_PENDING && a.sends_active==1);
    assert(!pause_complete && !queued_callback); finish_link();
    assert(!pause_complete && queue_clear==1 && queued_callback && !a.sends_active);
    queued_callback(queued_context,queued_item); queued_callback=NULL;
    assert(pause_complete==1 && freed_item==1 && !a.trial_pause_workitem);
    init(&a,&q); pause_complete=queue_clear=freed_item=0; a.sends_active=1;
    assert(KvpPause(&a,NULL)==NDIS_STATUS_PENDING && a.sends_active==2);
    finish_link(); assert(!pause_complete && !queued_callback && a.sends_active==1);
    memset(&send,0,sizeof(send)); send.owner_address=&send; send.adapter=&a; send.miniport=&a;
    assert(KvpAdapterCandidateWorkFinish(&send,&ticket)==NDIS_STATUS_SUCCESS);
    assert(ticket.miniport==&a && queue_clear==1); NdisMPauseComplete(ticket.miniport);
    assert(pause_complete==1 && !a.sends_active);
    puts("LAB_ONLY: Pause attend lien et envois; completion du lien differee sur work item");
    return 0;
}
