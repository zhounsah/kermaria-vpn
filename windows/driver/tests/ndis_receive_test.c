#include "ndis_receive_lab.h"
#include <assert.h>
#include <stdio.h>
static int fail_mdl, fail_nbl, indicated, freed_mdl, freed_nbl, current_irql;
PMDL IoAllocateMdl(void *address, ULONG length, int secondary, int charge, void *irp) {
    PMDL mdl;
    (void)secondary; (void)charge; (void)irp;
    if (fail_mdl) return NULL;
    mdl = malloc(sizeof(*mdl)); assert(mdl != NULL); mdl->bytes = address; mdl->length = length; return mdl;
}
void IoFreeMdl(PMDL mdl) { ++freed_mdl; free(mdl); }
void MmBuildMdlForNonPagedPool(PMDL mdl) { assert(mdl != NULL); }
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE pool, int context_size, int backfill, PMDL mdl, ULONG offset, ULONG length) {
    PNET_BUFFER_LIST result;
    (void)context_size; (void)backfill; (void)offset;
    assert(pool != NULL && mdl->length == length && mdl->bytes[0] == 42);
    if (fail_nbl) return NULL;
    result = malloc(sizeof(*result)); assert(result != NULL); return result;
}
void NdisFreeNetBufferList(PNET_BUFFER_LIST list) { ++freed_nbl; free(list); }
int KeGetCurrentIrql(void) { return current_irql; }
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE adapter, PNET_BUFFER_LIST list, int port, ULONG count, ULONG flags) {
    assert(adapter != NULL && list != NULL && port == NDIS_DEFAULT_PORT_NUMBER && count == 1);
    assert((flags & NDIS_RECEIVE_FLAGS_RESOURCES) != 0);
    assert(((flags & NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL) != 0) == (current_irql == DISPATCH_LEVEL));
    ++indicated;
}
int main(void) {
    UCHAR frame[60] = {42}; int adapter, pool;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, 59) == NDIS_STATUS_INVALID_LENGTH);
    current_irql = DISPATCH_LEVEL + 1;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_INVALID_DATA);
    current_irql = 0;
    fail_mdl = 1; assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_RESOURCES);
    fail_mdl = 0; fail_nbl = 1; assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_RESOURCES);
    assert(freed_mdl == 1 && freed_nbl == 0 && indicated == 0);
    fail_nbl = 0; current_irql = DISPATCH_LEVEL;
    assert(KvpRxIndicateCopy(&adapter, &pool, frame, sizeof(frame)) == NDIS_STATUS_SUCCESS);
    assert(freed_mdl == 2 && freed_nbl == 1 && indicated == 1);
    puts("LAB_ONLY: indication RX simulée et libération testées");
    return 0;
}
