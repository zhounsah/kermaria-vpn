#ifndef KVP_NDIS_RX_WORKER_LAB_H
#define KVP_NDIS_RX_WORKER_LAB_H
/* LAB_ONLY candidate; trial effect propagation is preparatory. The real
 * DATA_TRIAL control dispatch gate remains closed; no active RX producer. */
#include "ndis_data_candidate_lab.h"
#include "kvp_rx_retirement_lab.h"
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE
#error RX worker is restricted to the isolated LAB_ONLY candidate.
#endif
/* Trusted kernel-only inputs, all nonpaged. Caller holds valid Stage and
 * Worker tickets of this owner and has released all file, session and
 * dispatch references and completed the RX_PUSH IRP. Owner storage must remain
 * live throughout Submit, including duplicate concurrent attempts.
 * A successful serial transfer invalidates all old worker-ticket copies;
 * Submit then consumes the stage even on failure. A replay/invalid input
 * transfers nothing; the caller must discard any distinct stage it still
 * owns, and must not release a worker already transferred by another call.
 * PAUSED/RESOURCES from transfer roll back both old tickets.
 * No user pointer or FILE_OBJECT is retained. Success means enqueued, not
 * delivery. Driver/unload rundown and safe post-completion publication remain
 * external and unproven; do not wire this helper to the real resolver. */
NDIS_STATUS KvpRxWorkerSubmit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *stage,
    const KVP_RX_RETIREMENT_WORKER_TICKET *worker);
#endif
