/* LAB_ONLY: queue mechanics only, no NDIS work item or actual RX indication. */
#include "ndis_rx_detached_lab.h"
#define SLOT_FREE 0u
#define SLOT_STAGED 1u
#define SLOT_READY 2u
#define SLOT_ACTIVE 3u

VOID KvpRxDetachedInitialize(KVP_RX_DETACHED_QUEUE *q)
{
    NdisZeroMemory(q, sizeof(*q));
    NdisAllocateSpinLock(&q->lock);
}
VOID KvpRxDetachedDestroy(KVP_RX_DETACHED_QUEUE *q)
{
    /* Contract: caller has stopped and quiesced all entrants and consumers. */
    NdisFreeSpinLock(&q->lock);
    NdisZeroMemory(q, sizeof(*q));
}
NDIS_STATUS KvpRxDetachedOpen(KVP_RX_DETACHED_QUEUE *q)
{
    NDIS_STATUS result = NDIS_STATUS_NOT_ACCEPTED;
    if (!q) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&q->lock);
    if (!q->open && !q->active && !q->exhausted) {
        q->open = 1;
        result = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&q->lock);
    return result;
}
ULONG KvpRxDetachedStop(KVP_RX_DETACHED_QUEUE *q)
{
    ULONG i, active;
    NdisAcquireSpinLock(&q->lock);
    q->open = 0;
    for (i=0; i<KVP_RX_DETACHED_CAPACITY; ++i)
        if (q->slots[i].state != SLOT_ACTIVE)
            NdisZeroMemory(&q->slots[i], sizeof(q->slots[i]));
    active = q->active;
    NdisReleaseSpinLock(&q->lock);
    return active;
}
NDIS_STATUS KvpRxDetachedStage(KVP_RX_DETACHED_QUEUE *q, const UCHAR *frame,
    ULONG length, KVP_RX_DETACHED_TICKET *ticket)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_RESOURCES;
    if (!q || !frame || !ticket) return NDIS_STATUS_INVALID_DATA;
    if (length < KVP_RX_DETACHED_MIN || length > KVP_RX_DETACHED_MAX)
        return NDIS_STATUS_INVALID_LENGTH;
    NdisAcquireSpinLock(&q->lock);
    if (!q->open) status = NDIS_STATUS_PAUSED;
    else if (q->next_serial == ~(ULONG64)0) {
        /* Never recycle a serial. Stop explicitly purges any old slots. */
        q->open = 0; q->exhausted = 1; status = NDIS_STATUS_NOT_ACCEPTED;
    } else {
        for (i=0; i<KVP_RX_DETACHED_CAPACITY; ++i) {
            KVP_RX_DETACHED_SLOT *slot = &q->slots[i];
            if (slot->state != SLOT_FREE) continue;
            slot->serial = ++q->next_serial;
            slot->length = length;
            NdisMoveMemory(slot->bytes, frame, length);
            slot->state = SLOT_STAGED;
            ticket->slot = i; ticket->serial = slot->serial;
            status = NDIS_STATUS_SUCCESS; break;
        }
    }
    NdisReleaseSpinLock(&q->lock);
    return status;
}
NDIS_STATUS KvpRxDetachedCommit(KVP_RX_DETACHED_QUEUE *q,
    const KVP_RX_DETACHED_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!q || !ticket || ticket->slot >= KVP_RX_DETACHED_CAPACITY || !ticket->serial)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&q->lock);
    if (q->open && q->slots[ticket->slot].state == SLOT_STAGED &&
        q->slots[ticket->slot].serial == ticket->serial) {
        if (q->next_serial == ~(ULONG64)0) {
            q->open = 0; q->exhausted = 1;
        } else {
            q->slots[ticket->slot].ready_order = ++q->next_serial;
            q->slots[ticket->slot].state = SLOT_READY; status = NDIS_STATUS_SUCCESS;
        }
    }
    NdisReleaseSpinLock(&q->lock);
    return status;
}
NDIS_STATUS KvpRxDetachedDiscard(KVP_RX_DETACHED_QUEUE *q,
    const KVP_RX_DETACHED_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    KVP_RX_DETACHED_SLOT *slot;
    if (!q || !ticket || ticket->slot >= KVP_RX_DETACHED_CAPACITY || !ticket->serial)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&q->lock);
    slot = &q->slots[ticket->slot];
    if ((slot->state == SLOT_STAGED || slot->state == SLOT_READY) &&
        slot->serial == ticket->serial) {
        NdisZeroMemory(slot, sizeof(*slot)); status = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&q->lock);
    return status;
}
static NDIS_STATUS KvpRxDetachedTakeImpl(KVP_RX_DETACHED_QUEUE *q, UCHAR *destination,
    ULONG capacity, ULONG *length, KVP_RX_DETACHED_TICKET *ticket, const KVP_RX_DETACHED_TICKET *expected)
{
    ULONG i, index = KVP_RX_DETACHED_CAPACITY;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!q || !destination || !length || !ticket) return NDIS_STATUS_INVALID_DATA;
    *length = 0;
    NdisAcquireSpinLock(&q->lock);
    if (!q->open) status = NDIS_STATUS_PAUSED;
    else {
      for (i=0; i<KVP_RX_DETACHED_CAPACITY; ++i) {
        if (q->slots[i].state == SLOT_READY && (!expected ||
            (i==expected->slot && q->slots[i].serial==expected->serial)) &&
            (index == KVP_RX_DETACHED_CAPACITY ||
             q->slots[i].ready_order < q->slots[index].ready_order)) index = i;
      }
      if (index != KVP_RX_DETACHED_CAPACITY) {
        KVP_RX_DETACHED_SLOT *slot = &q->slots[index];
        *length = slot->length;
        if (capacity < slot->length) status = NDIS_STATUS_BUFFER_TOO_SHORT;
        else {
          NdisMoveMemory(destination, slot->bytes, slot->length);
          NdisZeroMemory(slot->bytes, sizeof(slot->bytes));
          ticket->slot = index; ticket->serial = slot->serial;
          slot->state = SLOT_ACTIVE; ++q->active;
          status = NDIS_STATUS_SUCCESS;
        }
      }
    }
    NdisReleaseSpinLock(&q->lock);
    return status;
}
NDIS_STATUS KvpRxDetachedTake(KVP_RX_DETACHED_QUEUE *q,UCHAR *destination,
    ULONG capacity,ULONG *length,KVP_RX_DETACHED_TICKET *ticket)
{ return KvpRxDetachedTakeImpl(q,destination,capacity,length,ticket,NULL); }
NDIS_STATUS KvpRxDetachedTakeExpected(KVP_RX_DETACHED_QUEUE *q,const KVP_RX_DETACHED_TICKET *expected,
    UCHAR *destination,ULONG capacity,ULONG *length,KVP_RX_DETACHED_TICKET *ticket)
{
    if(!expected || expected->slot>=KVP_RX_DETACHED_CAPACITY || !expected->serial) return NDIS_STATUS_INVALID_DATA;
    return KvpRxDetachedTakeImpl(q,destination,capacity,length,ticket,expected);
}
NDIS_STATUS KvpRxDetachedRelease(KVP_RX_DETACHED_QUEUE *q,
    const KVP_RX_DETACHED_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!q || !ticket || ticket->slot >= KVP_RX_DETACHED_CAPACITY || !ticket->serial)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&q->lock);
    if (q->slots[ticket->slot].state == SLOT_ACTIVE &&
        q->slots[ticket->slot].serial == ticket->serial) {
        NdisZeroMemory(&q->slots[ticket->slot], sizeof(q->slots[ticket->slot]));
        --q->active; status = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&q->lock);
    return status;
}
