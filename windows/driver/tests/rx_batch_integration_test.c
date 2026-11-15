/* Real batch, registry, session, link owner and extracted miniport bridges;
 * NDIS and forced owner admission are doubles. Not native Windows proof. */
#define main KvpEarlierTupleFixtureMain
#include "link_owner_tuple_test.c"
#undef main
#include "ndis_rx_batch_lab.h"
#include <stdlib.h>
int kvp_test_alloc_fail_after=-1;
typedef struct { NET_BUFFER nb; ULONG offset, mdl_offset; PMDL first_mdl, current_mdl; } TEST_NB;
ULONG *KvpTestNbDataOffset(PNET_BUFFER n) { return &((TEST_NB *)n)->offset; }
ULONG *KvpTestNbCurrentMdlOffset(PNET_BUFFER n) { return &((TEST_NB *)n)->mdl_offset; }
PMDL *KvpTestNbFirstMdl(PNET_BUFFER n) { return &((TEST_NB *)n)->first_mdl; }
PMDL *KvpTestNbCurrentMdl(PNET_BUFFER n) { return &((TEST_NB *)n)->current_mdl; }
static NDIS_IO_WORKITEM_FUNCTION *pending; static PVOID ctx; static NDIS_HANDLE item;
static int receives, pause_complete, nbl_live, mdl_live;
VOID KvpEventSignalLab(PVOID p) { assert(!p); }
VOID KvpEventReleaseLab(PVOID p) { assert(!p); }
PMDL IoAllocateMdl(void *p,ULONG n,int a,int b,void *c) { PMDL m=malloc(sizeof(*m));(void)a;(void)b;(void)c;assert(m);m->bytes=p;m->length=n;++mdl_live;return m; }
void MmBuildMdlForNonPagedPool(PMDL m) { assert(m); }
void IoFreeMdl(PMDL m) { --mdl_live;free(m); }
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE p,int c,int b,PMDL m,ULONG off,ULONG n)
{ PNET_BUFFER_LIST l=calloc(1,sizeof(*l));(void)p;(void)c;(void)b;(void)off;assert(l);l->first=calloc(1,sizeof(TEST_NB));assert(l->first);l->first->data=m->bytes;l->first->length=n;++nbl_live;return l; }
void NdisFreeNetBufferList(PNET_BUFFER_LIST l) { --nbl_live;free(l->first);free(l); }
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE h) { assert(h==&adapter);return malloc(1); }
void NdisFreeIoWorkItem(NDIS_HANDLE p) { free(p); }
void NdisQueueIoWorkItem(NDIS_HANDLE p,NDIS_IO_WORKITEM_FUNCTION *f,PVOID c) { assert(!pending);pending=f;ctx=c;item=p; }
void NdisMPauseComplete(NDIS_HANDLE h) { assert(h==&adapter && !adapter.sends_active);++pause_complete; }
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE h,PNET_BUFFER_LIST l,int port,ULONG count,ULONG flags)
{ ULONG n=0;assert(h==&adapter && !port && flags==NDIS_RECEIVE_FLAGS_RESOURCES);while(l){assert(NET_BUFFER_DATA_OFFSET(l->first)==0 && NET_BUFFER_CURRENT_MDL(l->first)==NET_BUFFER_FIRST_MDL(l->first));++n;l=l->next;}assert(n==count && count==64);++receives; }
static void run_pending(void) { NDIS_IO_WORKITEM_FUNCTION *f=pending; PVOID c=ctx; NDIS_HANDLE w=item;assert(f);pending=NULL;f(c,w); }
int main(void)
{
    KVP_RX_BATCH_JOB_LAB *job=NULL; KvpDataV2FrameLab frames[64]; UCHAR bytes[64][60]; ULONG i,filter=NDIS_PACKET_TYPE_DIRECTED,read=0,needed=0; ULONG64 out=0;
    fprintf(stderr,"integration: setup\n");setup();adapter.resources.tx=KvpNdisQueueCreate();assert(adapter.resources.tx);
    memcpy(adapter.instance_id,adapter.instance_entry.instance_id,16);memcpy(adapter.current_mac,adapter.instance_entry.mac,6);
    KvpOidStateInitialize(&adapter.resources.oid);assert(KvpOidConfigureIdentity(&adapter.resources.oid,adapter.current_mac,1500)==NDIS_STATUS_SUCCESS);
    assert(KvpOidSet(&adapter.resources.oid,OID_GEN_CURRENT_PACKET_FILTER,&filter,sizeof(filter),&read,&needed)==NDIS_STATUS_SUCCESS);
    adapter.resources.rx_batch_pool=KvpRxBatchPoolCreate(&adapter,&adapter);assert(adapter.resources.rx_batch_pool && nbl_live==256 && mdl_live==256);
    assert(prepare(adapter.instance_entry.candidate_epoch,kvp3,&out) && out);
    NdisAcquireSpinLock(&adapter.trial_link_owner.lock);adapter.trial_link_owner.active=1;
    adapter.trial_link_owner.pump_tx_deadline=deadline;adapter.trial_link_owner.pump_rx_deadline=deadline;NdisReleaseSpinLock(&adapter.trial_link_owner.lock);
    memset(bytes,0,sizeof(bytes));for(i=0;i<64;++i){memcpy(bytes[i],adapter.current_mac,6);frames[i].bytes=bytes[i];frames[i].length=60;}
    fprintf(stderr,"integration: prepare\n");assert(KvpRxBatchPrepareTrial(&session,&adapter.instance_entry,frames,64,&job)==NDIS_STATUS_SUCCESS);
    assert(adapter.sends_active==1 && adapter.trial_link_owner.rx_effects==1);
    drop_pins();KvpRxBatchSubmit(job);
    /* Model only: work remains admitted when Pause is marked pending. The
     * actual WorkFinish and effect-release bridges run after indication. */
    fprintf(stderr,"integration: worker\n");adapter.pause_pending=1;run_pending();assert(receives==1 && pause_complete==1 && !adapter.sends_active && !adapter.trial_link_owner.rx_effects);
    KvpRxBatchPoolDestroy(adapter.resources.rx_batch_pool);adapter.resources.rx_batch_pool=NULL;assert(!nbl_live && !mdl_live);
    fprintf(stderr,"integration: revoke\n");(void)KvpSessionStateRevoke(&session);
    fprintf(stderr,"integration: drain\n");assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    fprintf(stderr,"integration: stop\n");assert(KvpFileBindingStop(&file)==NDIS_STATUS_SUCCESS);
    fprintf(stderr,"integration: seal\n");KvpRxRetirementSeal(&retirement);assert(KvpRxRetirementPhase(&retirement)==KVP_RX_RETIRE_DONE);
    fprintf(stderr,"integration: destroy\n");KvpSessionStateDestroy(&session);KvpRxRetirementDestroy(&retirement);KvpFileBindingDestroy(&file);
    assert(KvpInstanceWithdrawAndDrain(&registry,&adapter.instance_entry)==NDIS_STATUS_SUCCESS);
    KvpLinkOwnerTrialDestroy(&adapter.trial_link_owner);NdisFreeSpinLock(&adapter.send_lock);KvpInstanceRegistryDestroy(&registry);
    KvpOidStateDestroy(&adapter.resources.oid);KvpNdisQueueDestroy(adapter.resources.tx);
    puts("RX batch: vrai registre/session/effet et WorkFinish miniport extrait, 64 NBL, Pause simulee: PASS");return 0;
}
