/* LAB_ONLY: the actual registry against pthread rundown stubs. */
#include "kvp_instance_registry_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 0; }
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static void *withdraw_thread(void *p) { (void)p; assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS); return NULL; }
int main(void) {
    KVP_INSTANCE_ENTRY_LAB *pin; pthread_t thread; int adapter; ULONG64 generations[65]; unsigned i;
    assert(KvpInstanceRegistryInitialize(&registry,100)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublish(&registry,&entry,42,&adapter)==NDIS_STATUS_SUCCESS);
    generations[0]=entry.generation;
    assert(KvpInstanceRecordHaltDrain(&registry,&entry)!=NDIS_STATUS_SUCCESS);
    pin=KvpInstanceAcquire(&registry,42,generations[0]); assert(pin);
    assert(!pthread_create(&thread,NULL,withdraw_thread,NULL));
    for (;;) { int published; NdisAcquireSpinLock(&registry.lock); published=entry.published; NdisReleaseSpinLock(&registry.lock); if(!published) break; sched_yield(); }
    assert(!KvpInstanceAcquire(&registry,42,generations[0]));
    /* The caller owns the entry: do not call Record concurrently with the
       in-progress withdrawal (withdrawal_drained is owner-only). */
    assert(!KvpInstanceHaltDrained(&registry,42,generations[0]));
    KvpInstanceRelease(pin); assert(!pthread_join(thread,NULL));
    assert(!KvpInstanceHaltDrained(&registry,42,generations[0]));
    assert(KvpInstanceRecordHaltDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceHaltDrained(&registry,42,generations[0]));
    assert(!KvpInstanceHaltDrained(&registry,43,generations[0]));
    assert(!KvpInstanceHaltDrained(&registry,42,generations[0]+1));
    for(i=1;i<65;i++) {
        KVP_INSTANCE_ENTRY_LAB e;
        KvpInstanceEntryInitialize(&e);
        assert(KvpInstancePublish(&registry,&e,42,&adapter)==NDIS_STATUS_SUCCESS);
        generations[i]=e.generation; assert(generations[i]>generations[i-1]);
        assert(KvpInstanceWithdrawAndDrain(&registry,&e)==NDIS_STATUS_SUCCESS);
        assert(KvpInstanceRecordHaltDrain(&registry,&e)==NDIS_STATUS_SUCCESS);
        assert(pthread_cond_destroy(&e.users.zero)==0); assert(pthread_mutex_destroy(&e.users.lock)==0);
        if(i==63) assert(KvpInstanceHaltDrained(&registry,42,generations[0]));
    }
    assert(!KvpInstanceHaltDrained(&registry,42,generations[0]));
    for(i=1;i<65;i++) assert(KvpInstanceHaltDrained(&registry,42,generations[i]));
    assert(!KvpInstanceHaltDrained(&registry,0,generations[64]));
    assert(!KvpInstanceHaltDrained(&registry,42,0));
    KvpInstanceRegistryDestroy(&registry);
    assert(pthread_cond_destroy(&entry.users.zero)==0); assert(pthread_mutex_destroy(&entry.users.lock)==0);
    assert(KvpInstanceRegistryInitialize(&registry,~(ULONG64)0)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublish(&registry,&entry,42,&adapter)==NDIS_STATUS_SUCCESS);
    assert(entry.generation == ~(ULONG64)0);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    { KVP_INSTANCE_ENTRY_LAB e; KvpInstanceEntryInitialize(&e);
      assert(KvpInstancePublish(&registry,&e,42,&adapter)!=NDIS_STATUS_SUCCESS);
      assert(pthread_cond_destroy(&e.users.zero)==0); assert(pthread_mutex_destroy(&e.users.lock)==0); }
    assert(!KvpInstanceHaltDrained(&registry,42,~(ULONG64)0));
    KvpInstanceRegistryDestroy(&registry);
    assert(pthread_cond_destroy(&entry.users.zero)==0); assert(pthread_mutex_destroy(&entry.users.lock)==0);
    puts("PASS retrait concurrent, exactitude et eviction 64 recus, epuisement generation"); return 0;
}
