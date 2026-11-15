/* LAB_ONLY adversarial misuse: retain a ticket beyond its owner's documented
 * lifetime, then reuse the owner storage after DONE. The memory is initialized
 * again before use; no freed address is dereferenced and no NDIS is executed. */
#include "kvp_rx_retirement_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "kvp_session_lease_lab.h"
/* Ownership-only fixture: no live data admission is exercised here. */
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease,
                                      const KVP_INSTANCE_ENTRY_LAB *entry)
{ (void)lease; (void)entry; return 0; }
#ifdef KVP_TEST_OLD_COMMIT_API
#define TEST_TAKE(o,d,c,l,w,e) KvpRxRetirementTake((o),(d),(c),(l),(e))
#define TEST_COMMIT(owner,ticket,worker) KvpRxRetirementCommit((owner),(ticket))
#else
#define TEST_TAKE(o,d,c,l,w,e) KvpRxRetirementTake((o),(d),(c),(l),(w),(e))
#define TEST_COMMIT(owner,ticket,worker) KvpRxRetirementCommit((owner),(ticket),(worker))
#endif

int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_RX_RETIREMENT_LAB same_storage; KVP_RX_RETIREMENT_TICKET stale,fresh,active;
#ifndef KVP_TEST_OLD_COMMIT_API
    KVP_RX_RETIREMENT_WORKER_TICKET worker;
#endif
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},a[60],b[60],out[60];
    ULONG length; int old_file,new_file,adapter,stale_accepted;
    memset(a,0xa1,sizeof(a)); memset(b,0xb2,sizeof(b));
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    entry.candidate_paused=0; /* fake Restart, no real NDIS */
    assert(KvpInstanceClaim(&registry,42,entry.generation,&old_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&same_storage,&registry,42,entry.generation,&old_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&same_storage,a,sizeof(a),&stale)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&same_storage);
    /* Newer models require acknowledgement of a stage retained at Seal. The
     * older model already reached DONE and rejects this redundant discard. */
    (void)KvpRxRetirementDiscard(&same_storage,&stale);
    assert(KvpRxRetirementPhase(&same_storage)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&same_storage);

    /* Same stack storage, live again under a distinct session/claim. */
    assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&same_storage,&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&same_storage,b,sizeof(b),&fresh)==NDIS_STATUS_SUCCESS);
#ifndef KVP_TEST_OLD_COMMIT_API
    assert(KvpRxRetirementWorkerAcquire(&same_storage,&worker)==NDIS_STATUS_SUCCESS);
#endif
    stale_accepted=(TEST_COMMIT(&same_storage,&stale,&worker)==NDIS_STATUS_SUCCESS);
    if(!stale_accepted) assert(TEST_COMMIT(&same_storage,&fresh,&worker)==NDIS_STATUS_SUCCESS);
    assert(TEST_TAKE(&same_storage,out,sizeof(out),&length,&worker,&active)==NDIS_STATUS_SUCCESS);
    assert(length==60 && memcmp(out,b,60)==0);
    assert(KvpRxRetirementRelease(&same_storage,&active)==NDIS_STATUS_SUCCESS);
#ifndef KVP_TEST_OLD_COMMIT_API
    assert(KvpRxRetirementWorkerRelease(&same_storage,&worker)==NDIS_STATUS_SUCCESS);
#endif
    KvpRxRetirementSeal(&same_storage); assert(KvpRxRetirementPhase(&same_storage)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&same_storage);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    if(stale_accepted) {
        puts("LAB_ONLY: ECHEC ABA : ancien ticket valide la trame d'une nouvelle claim au meme emplacement");
        return 2;
    }
    puts("LAB_ONLY: ancien ticket refuse apres reutilisation du stockage owner"); return 0;
}
