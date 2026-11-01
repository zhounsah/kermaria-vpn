/* Shared user-mode stubs only; no Windows IRQL or NDIS semantics. */
#include "ndis.h"
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=100; return 100; }
struct _KVP_NDIS_QUEUE;
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *queue) { (void)queue; }
