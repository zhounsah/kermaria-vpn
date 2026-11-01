#ifndef KVP_NDIS_LINK_LAB_H
#define KVP_NDIS_LINK_LAB_H
#include "kvp_ndis.h"

/* LAB_ONLY candidate, not called by the miniport. The caller must own an
 * adapter reference, serialize indications with session/Pause/Halt, and
 * provide connected=TRUE only after the authorized TX/RX path is usable.
 * An indication alone is not proof of a working tunnel. */
NDIS_STATUS KvpNdisIndicateLinkStateLab(NDIS_HANDLE miniport, BOOLEAN connected);
#endif
