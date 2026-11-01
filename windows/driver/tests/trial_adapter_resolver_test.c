/* LAB_ONLY fake adapter/lock model: no NDIS runtime claims. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../ndis_data_candidate_lab.h"
#define RtlCompareMemory(a,b,n) (memcmp((a),(b),(n))==0 ? (n) : 0)
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle;
    KVP_ADAPTER_RESOURCES resources;
    UCHAR current_mac[6], instance_id[16];
    NDIS_SPIN_LOCK send_lock;
    int stopping, removed;
    KVP_INSTANCE_ENTRY_LAB instance_entry;
} KVP_ADAPTER_CONTEXT;
#include "../ndis_adapter_trial_lab.inc"
static int fake_irql;
int KeGetCurrentIrql(void) { return fake_irql; }
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_ADAPTER_CONTEXT adapter;
static KVP_SESSION_STATE_LAB session;
static void init(void) {
    KVP_INSTANCE_ENTRY_LAB *e=&adapter.instance_entry;
    memset(&adapter,0,sizeof(adapter));
    memset(&registry,0,sizeof(registry));
    assert(pthread_mutex_init(&registry.lock,NULL)==0);
    assert(pthread_mutex_init(&adapter.send_lock,NULL)==0);
    assert(pthread_mutex_init(&session.lock,NULL)==0);
    session.phase=KVP_SESSION_ACTIVE;session.drain_started=0;
    adapter.miniport_handle=&adapter;
    adapter.resources.initialized=1;
    adapter.resources.tx=(KVP_NDIS_QUEUE *)&session;
    adapter.resources.rx_nbl_pool=&session;
    adapter.current_mac[0]=2;adapter.current_mac[5]=9;
    adapter.instance_id[0]=7;adapter.instance_id[15]=33;
    e->candidate_registry=&registry;
    e->adapter=&adapter;
    e->published=1; e->has_identity=1;
    e->luid=42; e->generation=123;
    e->candidate_epoch=11; e->candidate_claim_epoch=11;
    e->candidate_session=&session; e->candidate_owner=&session;
    e->claimant=&session;
    memcpy(e->mac,adapter.current_mac,6);
    memcpy(e->instance_id,adapter.instance_id,16);
}
static void expect_deny(void) {
    KVP_ADAPTER_DATA_VIEW_LAB view,zero;
    memset(&view,0xa5,sizeof(view));memset(&zero,0,sizeof(zero));
    assert(!KvpAdapterCandidateResolve(&adapter.instance_entry,&view));
    assert(memcmp(&view,&zero,sizeof(view))==0);
}
int main(void) {
    KVP_ADAPTER_DATA_VIEW_LAB v;
    KVP_INSTANCE_ENTRY_LAB *e=&adapter.instance_entry;
    init();
    assert(KvpAdapterCandidateResolve(e,&v));
    assert(v.resources==&adapter.resources && v.miniport==&adapter);
    assert(v.luid==42 && v.generation==123);
    assert(memcmp(v.mac,e->mac,6)==0);
    assert(memcmp(v.instance_id,e->instance_id,16)==0);
    e->candidate_paused=1;expect_deny();e->candidate_paused=0;
    e->candidate_claim_epoch=10;expect_deny();e->candidate_claim_epoch=11;
    e->candidate_epoch_exhausted=1;expect_deny();e->candidate_epoch_exhausted=0;
    e->candidate_session=NULL;expect_deny();e->candidate_session=&session;
    e->candidate_owner=NULL;expect_deny();e->candidate_owner=&session;
    e->claimant=NULL;expect_deny();e->claimant=&session;
    session.phase=KVP_SESSION_REVOKED;expect_deny();session.phase=KVP_SESSION_ACTIVE;
    session.drain_started=1;expect_deny();session.drain_started=0;
    e->published=0;expect_deny();e->published=1;
    e->has_identity=0;expect_deny();e->has_identity=1;
    adapter.stopping=1;expect_deny();adapter.stopping=0;
    adapter.removed=1;expect_deny();adapter.removed=0;
    adapter.resources.rx_nbl_pool=NULL;expect_deny();
    adapter.resources.rx_nbl_pool=&session;
    adapter.current_mac[5]=2;expect_deny();
    adapter.current_mac[5]=9;
    adapter.instance_id[15]=35;expect_deny();
    adapter.instance_id[15]=33;
    fake_irql=DISPATCH_LEVEL+1;expect_deny();fake_irql=0;
    assert(!KvpAdapterCandidateResolve(NULL,&v));
    assert(!KvpAdapterCandidateResolve(e,NULL));
    assert(KvpAdapterCandidateResolve(e,&v));
    pthread_mutex_destroy(&registry.lock);
    pthread_mutex_destroy(&adapter.send_lock);
    pthread_mutex_destroy(&session.lock);
    puts("LAB_ONLY: trial snapshot tested; no NDIS or real service");
    return 0;
}
