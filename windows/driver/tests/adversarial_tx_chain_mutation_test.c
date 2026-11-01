#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>

static NET_BUFFER first, second;
static int mutation;

/* Invoked during the second traversal, never during the validation pass. */
void kvp_test_before_get_data(PNET_BUFFER nb) {
    if (nb != &first || !mutation) return;
    if (mutation == 3) second.length = KVP_NDIS_TX_FRAME_MAX + 1;
    else first.next = mutation == 1 ? &second : NULL;
    mutation = 0;
}

int main(void) {
    UCHAR a[KVP_NDIS_FRAME_MIN] = {0x24};
    UCHAR b[KVP_NDIS_FRAME_MIN] = {0x42};
    UCHAR received[KVP_NDIS_FRAME_MAX];
    NET_BUFFER_LIST nbl;
    KVP_NDIS_QUEUE *q = KvpNdisQueueCreate();
    ULONG length = 0;
    assert(q != NULL);
    first.length = sizeof(a); first.data = a; first.next = &second;
    second.length = sizeof(b); second.data = b; second.next = NULL;
    nbl.first = &first; nbl.next = NULL; nbl.status = 0;

    /* Validation sees two buffers; copy sees only one. Must reject atomically. */
    mutation = 2;
    assert(KvpNdisQueuePushNbl(q, &nbl) == NDIS_STATUS_INVALID_DATA);
    assert(q->count == 0 && q->staging == 0);

    /* Validation sees one buffer; copy sees two. Must not exceed staging. */
    first.next = NULL; mutation = 1;
    assert(KvpNdisQueuePushNbl(q, &nbl) == NDIS_STATUS_INVALID_DATA);
    assert(q->count == 0 && q->staging == 0);

    /* A frame length changed after preflight cannot exceed the MTU. */
    first.next = &second; second.length = sizeof(b); mutation = 3;
    assert(KvpNdisQueuePushNbl(q, &nbl) == NDIS_STATUS_INVALID_LENGTH);
    assert(q->count == 0 && q->staging == 0);
    second.length = sizeof(b);

    /* An unchanged, valid two-frame chain still succeeds. */
    first.next = &second; mutation = 0;
    assert(KvpNdisQueuePushNbl(q, &nbl) == NDIS_STATUS_SUCCESS);
    assert(q->count == 2 && q->staging == 0);
    assert(KvpNdisQueuePop(q, received, sizeof(received), &length) == NDIS_STATUS_SUCCESS);
    assert(length == sizeof(a) && received[0] == a[0]);
    assert(KvpNdisQueuePop(q, received, sizeof(received), &length) == NDIS_STATUS_SUCCESS);
    assert(length == sizeof(b) && received[0] == b[0]);
    assert(q->count == 0);
    KvpNdisQueueDestroy(q);
    puts("LAB_ONLY: changing NBL chain rejected without publication");
    return 0;
}
