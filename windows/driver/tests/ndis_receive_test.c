#include "ndis_receive_lab.h"
#include <assert.h>
#include <stdio.h>
static pthread_mutex_t block_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t block_cond = PTHREAD_COND_INITIALIZER;
static int block_rx, entered_rx, release_rx;
static KVP_RX_GATE *thread_gate;
static int thread_adapter, thread_pool;
static int fail_mdl, fail_nbl, indicated, freed_mdl, freed_nbl, current_irql;
static int indication_active;
static KVP_RX_GATE *close_during_indication;
PMDL IoAllocateMdl(void *address, ULONG length, int secondary, int charge, void *irp) {
    PMDL mdl;
    (void)secondary; (void)charge; (void)irp;
    if (fail_mdl) return NULL;
    mdl = malloc(sizeof(*mdl)); assert(mdl != NULL); mdl->bytes = address; mdl->length = length; return mdl;
}
void IoFreeMdl(PMDL mdl) { assert(!indication_active); ++freed_mdl; free(mdl); }
void MmBuildMdlForNonPagedPool(PMDL mdl) { assert(mdl != NULL); }
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE pool, int context_size, int backfill, PMDL mdl, ULONG offset, ULONG length) {
    PNET_BUFFER_LIST result;
    (void)context_size; (void)backfill; (void)offset;
    assert(pool != NULL && mdl->length == length && mdl->bytes[0] == 42);
    if (fail_nbl) return NULL;
    result = malloc(sizeof(*result)); assert(result != NULL); return result;
}
void NdisFreeNetBufferList(PNET_BUFFER_LIST list) { assert(!indication_active); ++freed_nbl; free(list); }
int KeGetCurrentIrql(void) { return current_irql; }
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE adapter, PNET_BUFFER_LIST list, int port, ULONG count, ULONG flags) {
    assert(adapter != NULL && list != NULL && port == NDIS_DEFAULT_PORT_NUMBER && count == 1);
    assert(list->SourceHandle == adapter);
    assert((flags & NDIS_RECEIVE_FLAGS_RESOURCES) != 0);
    assert(((flags & NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL) != 0) == (current_irql == DISPATCH_LEVEL));
    ++indicated; indication_active = 1;
    if (close_during_indication) assert(KvpRxGateClose(close_during_indication) == 1);
    pthread_mutex_lock(&block_lock);
    if (block_rx) {
        entered_rx = 1;
        pthread_cond_broadcast(&block_cond);
        while (!release_rx) pthread_cond_wait(&block_cond, &block_lock);
    }
    pthread_mutex_unlock(&block_lock);
    indication_active = 0;
}
static void *receive_thread(void *unused) {
    UCHAR frame[60] = {42};
    (void)unused;
    assert(KvpRxIndicateBounded(thread_gate, &thread_adapter, &thread_pool, frame, sizeof(frame)) == NDIS_STATUS_SUCCESS);
    return NULL;
}
int main(void) {
    UCHAR frame[60] = {42}, oversized[1518] = {42}; int adapter, pool;
    KVP_RX_GATE gate;
    pthread_t worker;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, 59) == NDIS_STATUS_INVALID_LENGTH);
    current_irql = DISPATCH_LEVEL + 1;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_INVALID_DATA);
    current_irql = 0;
    /* RX access policy must match TX: deny VLAN tags and >1514 bytes. */
    frame[12] = 0x81; frame[13] = 0x00;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_NOT_SUPPORTED);
    frame[12] = 0x88; frame[13] = 0xa8;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_NOT_SUPPORTED);
    frame[12] = 0x08; frame[13] = 0x06;
    assert(KvpRxIndicateCopy(&adapter, &pool, oversized, 1515) == NDIS_STATUS_INVALID_LENGTH);
    assert(KvpRxIndicateCopy(&adapter, &pool, oversized, 1518) == NDIS_STATUS_INVALID_LENGTH);
    assert(indicated == 0 && freed_mdl == 0 && freed_nbl == 0);
    fail_mdl = 1; assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_RESOURCES);
    fail_mdl = 0; fail_nbl = 1; assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_RESOURCES);
    assert(freed_mdl == 1 && freed_nbl == 0 && indicated == 0);
    fail_nbl = 0; current_irql = DISPATCH_LEVEL;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_SUCCESS);
    assert(freed_mdl == 2 && freed_nbl == 1 && indicated == 1);
    KvpRxGateInitialize(&gate);
    gate.active = KVP_RX_MAX_CONCURRENT;
    assert(KvpRxIndicateBounded(&gate, &adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_RESOURCES);
    gate.active = 0; close_during_indication = &gate;
    assert(KvpRxIndicateBounded(&gate, &adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_SUCCESS);
    assert(gate.active == 0 && gate.closed);
    assert(KvpRxIndicateBounded(&gate, &adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_PAUSED);
    KvpRxGateDestroy(&gate);
    KvpRxGateInitialize(&gate); thread_gate = &gate; close_during_indication = NULL;
    block_rx = 1;
    assert(pthread_create(&worker, NULL, receive_thread, NULL) == 0);
    pthread_mutex_lock(&block_lock);
    while (!entered_rx) pthread_cond_wait(&block_cond, &block_lock);
    pthread_mutex_unlock(&block_lock);
    assert(KvpRxGateClose(&gate) == 1);
    assert(KvpRxIndicateBounded(&gate, &adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_PAUSED);
    pthread_mutex_lock(&block_lock); release_rx = 1;
    pthread_cond_broadcast(&block_cond); pthread_mutex_unlock(&block_lock);
    assert(pthread_join(worker, NULL) == 0);
    assert(KvpRxGateClose(&gate) == 0);
    KvpRxGateDestroy(&gate);
    puts("LAB_ONLY: indication RX simulée et libération testées");
    return 0;
}
