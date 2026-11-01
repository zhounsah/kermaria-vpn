/* LAB_ONLY: dispatch tests do not emulate a gate or perform NDIS effects. */
#include "../../kvp_data_bridge_contract_lab.h"
#include <assert.h>
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#include "../../ndis_data_candidate_lab.h"
#include "../../ndis_receive_lab.h"
#include "../../ndis_rx_worker_lab.h"
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *entry,
    KVP_ADAPTER_DATA_VIEW_LAB *view)
{ (void)entry; if(view) memset(view,0,sizeof(*view)); return FALSE; }
NDIS_STATUS KvpRxWorkerSubmit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *stage,
    const KVP_RX_RETIREMENT_WORKER_TICKET *worker)
{ (void)owner; (void)stage; (void)worker;
  assert(0 && "worker unexpectedly scheduled while resolver is closed");
  return NDIS_STATUS_NOT_ACCEPTED; }
/* The legacy control tests deliberately keep every candidate RX effect
 * closed. A separate RX integration bench supplies real helper callbacks. */
BOOLEAN KvpAdapterCandidateRxAcquire(KVP_SESSION_RESERVATION_LAB *session,
    KVP_ADAPTER_RX_REF_LAB *reference)
{ (void)session; (void)reference; return FALSE; }
NDIS_STATUS KvpAdapterCandidateRxFinish(KVP_ADAPTER_RX_REF_LAB *reference,
    KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{ (void)reference; (void)ticket; assert(0 && "RX finish unexpectedly reached"); return NDIS_STATUS_INVALID_DATA; }
VOID KvpAdapterCandidatePauseComplete(KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{ assert(ticket && ticket->miniport == NULL); }
NDIS_STATUS KvpOidQuery(KVP_OID_STATE *state, NDIS_OID oid, VOID *buffer,
    ULONG capacity, UINT *written, UINT *needed)
{ (void)state; (void)oid; (void)buffer; (void)capacity; (void)written; (void)needed;
  assert(0 && "OID unexpectedly reached"); return NDIS_STATUS_INVALID_DATA; }
int KvpOidAcceptDestination(KVP_OID_STATE *state, const UCHAR *destination,
    const UCHAR *current_mac)
{ (void)state; (void)destination; (void)current_mac;
  assert(0 && "RX filter unexpectedly reached"); return 0; }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE pool,
    const UCHAR *frame, ULONG length)
{ (void)adapter; (void)pool; (void)frame; (void)length;
  assert(0 && "RX indication unexpectedly reached"); return NDIS_STATUS_INVALID_DATA; }
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPop(KVP_NDIS_QUEUE *queue,
    UCHAR *destination, ULONG capacity, ULONG *length)
{ (void)queue; (void)destination; (void)capacity; (void)length;
  assert(0 && "TX queue pop unexpectedly reached"); return KVP_QUEUE_POP_INVALID; }
VOID KvpOidRecordTxServiceHandoff(KVP_OID_STATE *state, ULONG length)
{ (void)state; (void)length; assert(0 && "TX local handoff unexpectedly reached"); }
VOID KvpOidRecordTxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length)
{ (void)state; (void)destination; (void)length; assert(0 && "TX success unexpectedly reached"); }
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length)
{ (void)state; (void)destination; (void)length; assert(0 && "RX success unexpectedly reached"); }
#endif
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *file,
    KVP_DATA_GATE_RESOLVER_LAB resolver, UCHAR expected_operation,
    const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length, int *pause_ready)
{
    UNREFERENCED_PARAMETER(expected_operation);
    UNREFERENCED_PARAMETER(input_length);
    UNREFERENCED_PARAMETER(output);
    UNREFERENCED_PARAMETER(output_capacity);
    assert(file && resolver && input && output_length && pause_ready);
    assert(resolver((PVOID)file) == NULL);
    *output_length = 0;
    *pause_ready = 0;
    return NDIS_STATUS_NOT_ACCEPTED;
}
