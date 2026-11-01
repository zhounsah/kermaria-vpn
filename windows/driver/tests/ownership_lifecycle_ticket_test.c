#include "ndis_lifecycle_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#define THREADS 16
static KVP_PAUSE_TICKET_LAB ticket;
static int adapter_reference, miniport_handle;
typedef struct { int index; int result; } WORK;
static void *complete_candidate(void *arg)
{
    WORK *work=(WORK *)arg;
    PVOID reference=NULL; NDIS_HANDLE handle=NULL;
    if ((work->index & 1)==0) KvpPauseTicketMarkReturned(&ticket);
    else KvpPauseTicketMarkDrained(&ticket);
    work->result=KvpPauseTicketTake(&ticket,&reference,&handle);
    if (work->result) assert(reference==&adapter_reference && handle==&miniport_handle);
    else assert(reference==NULL && handle==NULL);
    return NULL;
}
int main(void)
{
    pthread_t threads[THREADS]; WORK work[THREADS];
    int i, winners=0;
    PVOID reference=NULL; NDIS_HANDLE handle=NULL;
    assert(KvpPauseTicketInitialize(&ticket,NULL,&miniport_handle)==NDIS_STATUS_INVALID_DATA);
    assert(KvpPauseTicketInitialize(&ticket,&adapter_reference,&miniport_handle)==NDIS_STATUS_SUCCESS);
    assert(!KvpPauseTicketTake(&ticket,&reference,&handle));
    KvpPauseTicketMarkDrained(&ticket);
    assert(!KvpPauseTicketTake(&ticket,&reference,&handle));
    for (i=0; i<THREADS; ++i) {
        work[i].index=i; work[i].result=0;
        assert(pthread_create(&threads[i],NULL,complete_candidate,&work[i])==0);
    }
    for (i=0; i<THREADS; ++i) { assert(pthread_join(threads[i],NULL)==0); winners+=work[i].result; }
    assert(winners==1);
    assert(!KvpPauseTicketTake(&ticket,&reference,&handle));
    KvpPauseTicketDestroy(&ticket);
    /* Reverse ordering: PENDING return alone cannot complete a live receive. */
    assert(KvpPauseTicketInitialize(&ticket,&adapter_reference,&miniport_handle)==NDIS_STATUS_SUCCESS);
    KvpPauseTicketMarkReturned(&ticket);
    assert(!KvpPauseTicketTake(&ticket,&reference,&handle));
    KvpPauseTicketMarkDrained(&ticket);
    assert(KvpPauseTicketTake(&ticket,&reference,&handle));
    assert(reference==&adapter_reference && handle==&miniport_handle);
    KvpPauseTicketDestroy(&ticket);
    puts("LAB_ONLY: pause ticket waits for drain and return; exactly one reference transfer");
    return 0;
}
