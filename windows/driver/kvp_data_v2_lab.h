#ifndef KVP_DATA_V2_LAB_H
#define KVP_DATA_V2_LAB_H
/* Original Kermaria wire contract; no SoftEther code is incorporated. */
#include "kvp_ipc_contract_lab.h"
#define KVP_DATA_V2_VERSION 2u
#define KVP_DATA_V2_REQUEST_SIZE 64u
#define KVP_DATA_V2_REPLY_SIZE 16u
#define KVP_DATA_V2_MAX_FRAMES 64u
#define KVP_DATA_V2_MAX_FRAME 1514u
#define KVP_DATA_V2_MAX_BODY (KVP_DATA_V2_MAX_FRAMES * (4u + KVP_DATA_V2_MAX_FRAME))
#define KVP_DATA_V2_MAX_REQUEST (KVP_DATA_V2_REQUEST_SIZE + KVP_DATA_V2_MAX_BODY)
#define KVP_DATA_V2_MAX_REPLY (KVP_DATA_V2_REPLY_SIZE + KVP_DATA_V2_MAX_BODY)
#define KVP_DATA_V2_CAPS_SIZE 32u
#define KVP_DATA_V2_COUNTERS 32u
#define KVP_DATA_V2_STATS_SIZE (16u + 8u * KVP_DATA_V2_COUNTERS)
#define KVP_DATA_V2_TX 1u
#define KVP_DATA_V2_RX 2u
#define KVP_DATA_V2_NOTIFY 3u
#define KVP_DATA_V2_STATS 4u
#define KVP_DATA_V2_EVENT_FEATURE 1u
#define KVP_DATA_V2_TX_FEATURE 2u
#define KVP_DATA_V2_RX_FEATURE 4u
#define KVP_DATA_V2_STATS_FEATURE 8u
/* Request: KVD2, u16 version, u16 operation, instance[16], org[16],
 * u64 instance generation, u32 count, u32 body bytes, u64 event handle.
 * Only NOTIFY may contain a nonzero event handle. Zero detaches the caller's
 * notification. TX count is the requested limit; RX is an exact frame count.
 * Bodies: repeated { u32 LE length; untagged Ethernet bytes }, no padding.
 * Reply: KVR2, u16 version, u16 operation, u32 count, u32 body bytes.
 * RX acknowledges an atomic local copy, never NDIS/remote delivery.
 * Caps request KDC2/u16(2)/u16(8); reply KDC2/u16(2)/u16(32), then u32
 * features, max frames, max frame, max reply, queue capacity, reserved zero.
 * Stats request uses the bound KVD2 header; reply KVS2/u16(2)/u16(272),
 * u64 instance generation, then 32 u64 LE counters in the order below.
 * No nonce, handle, pointer, absolute lease deadline or secret is returned. */
typedef struct KvpDataV2FrameLab {
    const KvpIpcByte *bytes;
    KvpIpcU32 length;
} KvpDataV2FrameLab;
typedef struct KvpDataV2RequestLab {
    KvpIpcU32 operation, count, body_bytes;
    KvpIpcU64 event_handle;
    KvpDataV2FrameLab frames[KVP_DATA_V2_MAX_FRAMES];
} KvpDataV2RequestLab;
typedef enum KvpDataV2CounterLab {
    KvpV2TxSingleCalls, KvpV2RxSingleCalls, KvpV2TxBatchCalls, KvpV2RxBatchCalls,
    KvpV2NotifyCalls, KvpV2StatsCalls, KvpV2TxFrames, KvpV2RxFrames,
    KvpV2TxBytes, KvpV2RxBytes, KvpV2TxEmpty, KvpV2RxBusy,
    KvpV2AccessDenied, KvpV2InvalidFrame, KvpV2Io100ns, KvpV2TxDepth,
    KvpV2TxHighWater, KvpV2TxFullDrops, KvpV2TxProduced, KvpV2TxConsumed,
    KvpV2RxPoolInUse, KvpV2RxPoolHighWater, KvpV2RxPoolBusy,
    KvpV2RxIndicated, KvpV2RxDiscarded, KvpV2RxBatchIndications,
    KvpV2RxIndication100ns, KvpV2TxStagingAllocations, KvpV2RxWorkAllocations,
    KvpV2TxAllocationFailures, KvpV2TxNotifySignals, KvpV2TxStagingBusy
} KvpDataV2CounterLab;
int KvpDataV2ParseLab(const KvpIpcByte *input, KvpIpcSize length,
    const KvpIpcBindingLab *binding, KvpDataV2RequestLab *request);
void KvpDataV2WriteReplyLab(KvpIpcByte *output, KvpIpcU32 operation,
    KvpIpcU32 count, KvpIpcU32 body_bytes);
#endif
