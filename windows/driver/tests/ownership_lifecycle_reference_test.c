#include "ndis_lifecycle_lab.h"
#include "kvp_instance_registry_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static int halted;
static void *halt_thread(void *unused)
{
    (void)unused;
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    pthread_mutex_lock(&lock); halted=1; pthread_mutex_unlock(&lock); return NULL;
}
int main(void)
{
    KVP_PAUSE_TICKET_LAB ticket;
    KVP_INSTANCE_ENTRY_LAB *reference;
    PVOID transferred=NULL; NDIS_HANDLE handle=NULL;
    pthread_t thread; int adapter, miniport;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublish(&registry,&instance,42,&adapter)==NDIS_STATUS_SUCCESS);
    reference=KvpInstanceAcquire(&registry,42,instance.generation); assert(reference==&instance);
    assert(KvpPauseTicketInitialize(&ticket,reference,&miniport)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&thread,NULL,halt_thread,NULL)==0);
    for (;;) {
        int published;
        NdisAcquireSpinLock(&registry.lock); published=instance.published; NdisReleaseSpinLock(&registry.lock);
        if (!published) break;
        sched_yield();
    }
    KvpPauseTicketMarkDrained(&ticket);
    assert(!KvpPauseTicketTake(&ticket,&transferred,&handle));
    pthread_mutex_lock(&lock); assert(!halted); pthread_mutex_unlock(&lock);
    KvpPauseTicketMarkReturned(&ticket); /* test harness only: not an NDIS hook */
    assert(KvpPauseTicketTake(&ticket,&transferred,&handle));
    assert(transferred==reference && handle==&miniport);
    pthread_mutex_lock(&lock); assert(!halted); pthread_mutex_unlock(&lock);
    KvpInstanceRelease((KVP_INSTANCE_ENTRY_LAB *)transferred);
    assert(pthread_join(thread,NULL)==0 && halted);
    KvpPauseTicketDestroy(&ticket); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: pause ticket retains instance until explicit transfer/release"); return 0;
}
