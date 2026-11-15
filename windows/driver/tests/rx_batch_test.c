/* LAB_ONLY doubles; no claim about real NDIS, PnP or IRQL. */
#include "ndis_rx_batch_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

int kvp_test_alloc_fail_after=-1;
static KVP_ADAPTER_RESOURCES resources;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static KVP_SESSION_STATE_LAB session;
static int adapter, current=1, fail_workitem, work, pins, live_mdl, live_nbl, indicated, discards, successes, completions;
static int fail_mdl_after=-1, fail_nbl_after=-1, inline_work, fail_work_acquire;
static NDIS_IO_WORKITEM_FUNCTION *pending;
static PVOID pending_ctx; static NDIS_HANDLE pending_item;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static int block_receive, in_receive, release_receive, halt_done, pause_requested;
static atomic_ullong ticks;
static int nbl_pools;
NDIS_HANDLE NdisAllocateNetBufferListPool(NDIS_HANDLE h,const NET_BUFFER_LIST_POOL_PARAMETERS *p)
{ assert(h && p);++nbl_pools;return malloc(1); }
void NdisFreeNetBufferListPool(NDIS_HANDLE h) { assert(h && nbl_pools>0);--nbl_pools;free(h); }
KVP_NDIS_QUEUE *KvpNdisQueueCreate(VOID) { return (KVP_NDIS_QUEUE *)calloc(1,sizeof(KVP_NDIS_QUEUE)); }
VOID KvpNdisQueueDestroy(KVP_NDIS_QUEUE *p) { free(p); }
VOID KvpOidStateInitialize(KVP_OID_STATE *p) { memset(p,0,sizeof(*p)); }
VOID KvpOidStateDestroy(KVP_OID_STATE *p) { (void)p; }
typedef struct { NET_BUFFER nb; ULONG offset, mdl_offset; PMDL first_mdl, current_mdl; } TEST_NB;
ULONG *KvpTestNbDataOffset(PNET_BUFFER nb) { return &((TEST_NB *)nb)->offset; }
ULONG *KvpTestNbCurrentMdlOffset(PNET_BUFFER nb) { return &((TEST_NB *)nb)->mdl_offset; }
PMDL *KvpTestNbFirstMdl(PNET_BUFFER nb) { return &((TEST_NB *)nb)->first_mdl; }
PMDL *KvpTestNbCurrentMdl(PNET_BUFFER nb) { return &((TEST_NB *)nb)->current_mdl; }
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return atomic_fetch_add(&ticks,10); }
PMDL IoAllocateMdl(void *p,ULONG n,int a,int b,void *c) { PMDL m; (void)a;(void)b;(void)c; if(fail_mdl_after==0)return NULL;if(fail_mdl_after>0)--fail_mdl_after;m=malloc(sizeof(*m));if(m){ m->bytes=p;m->length=n;++live_mdl; } return m; }
void IoFreeMdl(PMDL m) { --live_mdl; free(m); }
void MmBuildMdlForNonPagedPool(PMDL m) { assert(m); }
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE p,int a,int b,PMDL m,ULONG o,ULONG n)
{ PNET_BUFFER_LIST l; (void)p;(void)a;(void)b;(void)o; if(fail_nbl_after==0)return NULL;if(fail_nbl_after>0)--fail_nbl_after;l=calloc(1,sizeof(*l)); assert(l); l->first=calloc(1,sizeof(TEST_NB)); assert(l->first); l->first->data=m->bytes; l->first->length=n; NET_BUFFER_FIRST_MDL(l->first)=m; NET_BUFFER_CURRENT_MDL(l->first)=m; ++live_nbl; return l; }
void NdisFreeNetBufferList(PNET_BUFFER_LIST l) { assert(!l->next); --live_nbl; free(l->first); free(l); }
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE h) { assert(h==&adapter); return fail_workitem ? NULL : malloc(1); }
void NdisFreeIoWorkItem(NDIS_HANDLE p) { free(p); }
void NdisQueueIoWorkItem(NDIS_HANDLE p,NDIS_IO_WORKITEM_FUNCTION *f,PVOID ctx) { assert(!pending);if(inline_work){f(ctx,p);return;} pending=f;pending_ctx=ctx;pending_item=p; }
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *e,KVP_ADAPTER_DATA_VIEW_LAB *v)
{ assert(e==&entry); v->resources=&resources;v->miniport=&adapter;return 1; }
BOOLEAN KvpDataCandidateEffectAcquireTrial(KVP_SESSION_STATE_LAB *s,KVP_INSTANCE_ENTRY_LAB *e,ULONG kind,KVP_TRIAL_EFFECT_LAB *f)
{ assert(s && e==&entry && kind==KVP_LINK_EFFECT_RX_TRIAL); if (!current) return 0; f->release_owner=f; f->instance=e; f->resources=&resources;f->miniport=&adapter; pthread_mutex_lock(&lock); ++pins; pthread_mutex_unlock(&lock);return 1; }
BOOLEAN KvpDataCandidateEffectCurrentTrial(KVP_TRIAL_EFFECT_LAB *f) { assert(f->release_owner==f); return current; }
NDIS_STATUS KvpDriverTrialEffectRelease(KVP_TRIAL_EFFECT_LAB *f)
{ assert(f->release_owner==f); f->release_owner=NULL; f->instance=NULL; f->resources=NULL;f->miniport=NULL; pthread_mutex_lock(&lock);--pins;pthread_cond_broadcast(&cond);pthread_mutex_unlock(&lock);return NDIS_STATUS_SUCCESS; }
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquire(KVP_INSTANCE_REGISTRY_LAB *r,ULONG64 l,ULONG64 g)
{ assert(r==&registry && l==entry.luid && g==entry.generation);pthread_mutex_lock(&lock);++pins;pthread_mutex_unlock(&lock);return &entry; }
VOID KvpInstanceRelease(KVP_INSTANCE_ENTRY_LAB *e)
{ assert(e==&entry);pthread_mutex_lock(&lock);--pins;pthread_cond_broadcast(&cond);pthread_mutex_unlock(&lock); }
BOOLEAN KvpAdapterCandidateWorkAcquire(KVP_INSTANCE_ENTRY_LAB *e,KVP_ADAPTER_WORK_REF_LAB *r)
{ assert(e==&entry);if(fail_work_acquire)return 0;pthread_mutex_lock(&lock);++work;pthread_mutex_unlock(&lock);r->owner_address=r;r->adapter=&adapter;r->miniport=&adapter;r->resources=&resources;return 1; }
NDIS_STATUS KvpAdapterCandidateWorkFinish(KVP_ADAPTER_WORK_REF_LAB *r,KVP_ADAPTER_PAUSE_TICKET_LAB *t)
{ assert(r->owner_address==r);memset(r,0,sizeof(*r));pthread_mutex_lock(&lock);--work;if(pause_requested && !work){t->miniport=&adapter;t->owner_address=t;}pthread_cond_broadcast(&cond);pthread_mutex_unlock(&lock);return NDIS_STATUS_SUCCESS; }
VOID KvpAdapterCandidatePauseComplete(KVP_ADAPTER_PAUSE_TICKET_LAB *t) { if(t->miniport) { assert(t->owner_address==t);++completions; } }
NDIS_STATUS KvpOidQuery(KVP_OID_STATE *s,NDIS_OID oid,VOID *p,ULONG n,UINT *written,UINT *needed)
{ assert(s==&resources.oid && oid==OID_GEN_MAXIMUM_TOTAL_SIZE && n==sizeof(ULONG));*(ULONG *)p=1514;*written=sizeof(ULONG);*needed=0;return NDIS_STATUS_SUCCESS; }
int KvpOidAcceptDestination(KVP_OID_STATE *s,const UCHAR *d,const UCHAR *m) { (void)s;(void)m;return d[0]!=9; }
VOID KvpOidRecordRxDiscard(KVP_OID_STATE *s) { assert(s==&resources.oid);++discards; }
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *s,const UCHAR d[6],ULONG n) { assert(s==&resources.oid && d && n>=60);++successes; }
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE h,PNET_BUFFER_LIST n,int port,ULONG count,ULONG flags)
{ ULONG i=0; assert(h==&adapter && port==NDIS_DEFAULT_PORT_NUMBER && flags==NDIS_RECEIVE_FLAGS_RESOURCES); while(n){PNET_BUFFER nb=n->first;assert(n->SourceHandle==h && nb->length>=60);assert(NET_BUFFER_DATA_OFFSET(nb)==0 && NET_BUFFER_CURRENT_MDL_OFFSET(nb)==0 && NET_BUFFER_FIRST_MDL(nb) && NET_BUFFER_CURRENT_MDL(nb)==NET_BUFFER_FIRST_MDL(nb));NET_BUFFER_DATA_OFFSET(nb)=7;NET_BUFFER_CURRENT_MDL_OFFSET(nb)=7;NET_BUFFER_CURRENT_MDL(nb)=NULL;++i;n=n->next;}assert(i==count);++indicated;
  pthread_mutex_lock(&lock);if(block_receive){in_receive=1;pthread_cond_broadcast(&cond);while(!release_receive)pthread_cond_wait(&cond,&lock);}pthread_mutex_unlock(&lock); }
static void *run_worker(void *unused) { NDIS_IO_WORKITEM_FUNCTION *f=pending;PVOID c=pending_ctx;NDIS_HANDLE w=pending_item;(void)unused;pending=NULL;f(c,w);return NULL; }
static void *run_halt(void *unused) { (void)unused;pthread_mutex_lock(&lock);while(work || pins)pthread_cond_wait(&cond,&lock);halt_done=1;pthread_mutex_unlock(&lock);return NULL; }
int main(void)
{
    KVP_RX_BATCH_POOL_LAB *pool; KVP_RX_BATCH_JOB_LAB *jobs[5];
    KvpDataV2FrameLab frames[64]; UCHAR bytes[64][60]; ULONG64 counters[32]={0}; ULONG i; pthread_t worker_thread,halt_thread;
    KVP_ADAPTER_RESOURCES integrated;
    memset(&entry,0,sizeof(entry));entry.candidate_registry=&registry;entry.luid=1;entry.generation=1;entry.mac[0]=2;
    /* Actual resource initializer plus actual 256-MDL/NBL batch pool. */
    fail_mdl_after=65;assert(KvpResourcesInitialize(&integrated,&adapter)==NDIS_STATUS_RESOURCES);
    assert(!integrated.initialized && !nbl_pools && !live_mdl && !live_nbl);fail_mdl_after=-1;
    assert(KvpResourcesInitialize(&integrated,&adapter)==NDIS_STATUS_SUCCESS);
    assert(integrated.rx_batch_pool && nbl_pools==1 && live_mdl==256 && live_nbl==256);
    KvpResourcesDestroy(&integrated);assert(!nbl_pools && !live_mdl && !live_nbl);
    fail_mdl_after=65; assert(!KvpRxBatchPoolCreate(&adapter,&resources) && !live_mdl && !live_nbl); fail_mdl_after=-1;
    fail_nbl_after=127; assert(!KvpRxBatchPoolCreate(&adapter,&resources) && !live_mdl && !live_nbl); fail_nbl_after=-1;
    fail_nbl_after=255; assert(!KvpRxBatchPoolCreate(&adapter,&resources) && !live_mdl && !live_nbl); fail_nbl_after=-1;
    pool=KvpRxBatchPoolCreate(&adapter,&resources);assert(pool && live_mdl==256 && live_nbl==256);resources.rx_batch_pool=pool;
    memset(bytes,0,sizeof(bytes));for(i=0;i<64;++i){bytes[i][0]=2;frames[i].bytes=bytes[i];frames[i].length=60;}
    jobs[0]=(KVP_RX_BATCH_JOB_LAB *)&adapter;assert(KvpRxBatchPrepareTrial(NULL,&entry,frames,1,&jobs[0])==NDIS_STATUS_INVALID_DATA && !jobs[0]);
    assert(KvpRxBatchPrepareTrial(&session,NULL,frames,1,&jobs[0])==NDIS_STATUS_INVALID_DATA && !jobs[0]);
    assert(KvpRxBatchPrepareTrial(&session,&entry,frames,0,&jobs[0])==NDIS_STATUS_INVALID_DATA && !jobs[0]);
    assert(KvpRxBatchPrepareTrial(&session,&entry,frames,65,&jobs[0])==NDIS_STATUS_INVALID_DATA && !jobs[0]);
    frames[0].length=59;assert(KvpRxBatchPrepareTrial(&session,&entry,frames,1,&jobs[0])==NDIS_STATUS_INVALID_LENGTH && !jobs[0]);frames[0].length=60;
    bytes[0][12]=0x81;bytes[0][13]=0;assert(KvpRxBatchPrepareTrial(&session,&entry,frames,1,&jobs[0])==NDIS_STATUS_NOT_SUPPORTED && !jobs[0]);bytes[0][12]=0;
    current=0;assert(KvpRxBatchPrepareTrial(&session,&entry,frames,1,&jobs[0])==NDIS_STATUS_NOT_ACCEPTED && !jobs[0] && !work && !pins);current=1;
    fail_workitem=1;assert(KvpRxBatchPrepareTrial(&session,&entry,frames,1,&jobs[0])==NDIS_STATUS_RESOURCES && !jobs[0] && !pins && !work);fail_workitem=0;
    fail_work_acquire=1;assert(KvpRxBatchPrepareTrial(&session,&entry,frames,1,&jobs[0])==NDIS_STATUS_NOT_ACCEPTED && !jobs[0] && !pins && !work);fail_work_acquire=0;
    for(i=0;i<4;++i) assert(KvpRxBatchPrepareTrial(&session,&entry,frames,64,&jobs[i])==NDIS_STATUS_SUCCESS);
    assert(KvpRxBatchPrepareTrial(&session,&entry,frames,1,&jobs[4])==NDIS_STATUS_RESOURCES && !jobs[4]);
    for(i=1;i<4;++i) KvpRxBatchDiscard(jobs[i]);
    /* Simulate CLEANUP/CLOSE during completion: current association revoked;
       submit only after that callback returns. No captured session is used. */
    current=0;KvpRxBatchSubmit(jobs[0]);run_worker(NULL);assert(indicated==0 && !pins && !work);
    current=1;bytes[1][0]=9;
    assert(KvpRxBatchPrepareTrial(&session,&entry,frames,3,&jobs[0])==NDIS_STATUS_SUCCESS);
    memset(bytes,0,sizeof(bytes)); /* prove private frame copy */
    block_receive=1; KvpRxBatchSubmit(jobs[0]); assert(pthread_create(&worker_thread,NULL,run_worker,NULL)==0);
    pthread_mutex_lock(&lock);while(!in_receive)pthread_cond_wait(&cond,&lock);pause_requested=1;pthread_mutex_unlock(&lock);
    assert(pthread_create(&halt_thread,NULL,run_halt,NULL)==0);
    pthread_mutex_lock(&lock);assert(work==1 && pins==2 && !halt_done && completions==0);release_receive=1;pthread_cond_broadcast(&cond);pthread_mutex_unlock(&lock);
    pthread_join(worker_thread,NULL);pthread_join(halt_thread,NULL);
    assert(halt_done && completions==1 && indicated==1 && successes==2 && !pins && !work);
    KvpRxBatchSnapshotCounters(pool,counters);
    assert(counters[20]==0 && counters[21]==4 && counters[22]==1 && counters[23]==2 && counters[24]==257 && counters[25]==1 && counters[26]==10 && counters[28]==6);
    /* A queue callback can complete inline, including recycling its slot. */
    pause_requested=0; block_receive=0; inline_work=1;
    {
    KVP_SESSION_STATE_LAB *old_session=calloc(1,sizeof(*old_session));
    UCHAR *old_frame=calloc(1,60);
    assert(old_session && old_frame);old_frame[0]=2;frames[0].bytes=old_frame;
    assert(KvpRxBatchPrepareTrial(old_session,&entry,frames,1,&jobs[0])==NDIS_STATUS_SUCCESS);
    /* Completion destroys both captured inputs. ASan catches later reads. */
    free(old_session);free(old_frame);frames[0].bytes=bytes[0];
    KvpRxBatchSubmit(jobs[0]);assert(indicated==2 && !work && !pins);
    }
    /* Reuse the same slot: each upper-driver offset mutation must be reset.
       Exercise the actual 64-NBL indication, not just 64-frame staging. */
    for(i=0;i<64;++i){ bytes[i][0]=2; frames[i].bytes=bytes[i]; }
    assert(KvpRxBatchPrepareTrial(&session,&entry,frames,64,&jobs[0])==NDIS_STATUS_SUCCESS);
    KvpRxBatchSubmit(jobs[0]);assert(indicated==3 && successes==67 && !work && !pins);
    KvpRxBatchPoolDestroy(pool);assert(!live_mdl && !live_nbl);
    puts("RX batch: saturation, copie, close, chaine RESOURCES, Pause et Halt concurrents: PASS");return 0;
}
