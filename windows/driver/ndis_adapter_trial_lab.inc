/* LAB_ONLY trial. Every caller MUST own a live instance rundown reference.
 * The registry lock protects publication; adapter teardown waits for pins. */
BOOLEAN KvpDriverResolvePinnedAdapterTrialLab(KVP_INSTANCE_ENTRY_LAB *entry,
                                              KVP_ADAPTER_DATA_VIEW_LAB *view)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_ADAPTER_CONTEXT *adapter = NULL;
    BOOLEAN accepted = FALSE;
    if (view) NdisZeroMemory(view, sizeof(*view));
    if (!entry || !view || KeGetCurrentIrql() > DISPATCH_LEVEL)
        return FALSE;
    registry = entry->candidate_registry;
    if (!registry) return FALSE;
    NdisAcquireSpinLock(&registry->lock);
    /* No caller-controlled LUID, generation or MAC can grant admission. */
    if (entry->published && entry->candidate_registry == registry &&
        !entry->candidate_paused && !entry->candidate_epoch_exhausted &&
        entry->candidate_claim_epoch == entry->candidate_epoch &&
        entry->candidate_session &&
        entry->candidate_owner == entry->candidate_session &&
        entry->claimant && entry->has_identity &&
        entry->luid && entry->generation && entry->adapter) {
        KVP_SESSION_STATE_LAB *session = (KVP_SESSION_STATE_LAB *)entry->candidate_session;
        NdisAcquireSpinLock(&session->lock);
        if (session->phase == KVP_SESSION_ACTIVE && !session->drain_started)
            adapter = (KVP_ADAPTER_CONTEXT *)entry->adapter;
        NdisReleaseSpinLock(&session->lock);
    }
    if (adapter && &adapter->instance_entry == entry &&
        adapter->resources.initialized && adapter->resources.tx &&
        adapter->resources.rx_nbl_pool && adapter->miniport_handle &&
        RtlCompareMemory(adapter->instance_id, entry->instance_id, 16) == 16 &&
        RtlCompareMemory(adapter->current_mac, entry->mac, 6) == 6) {
        NdisAcquireSpinLock(&adapter->send_lock);
        if (!adapter->stopping && !adapter->removed) {
            view->resources = &adapter->resources;
            view->miniport = adapter->miniport_handle;
            view->luid = entry->luid;
            view->generation = entry->generation;
            NdisMoveMemory(view->instance_id, entry->instance_id, 16);
            NdisMoveMemory(view->mac, entry->mac, 6);
            accepted = (BOOLEAN)1;
        }
        NdisReleaseSpinLock(&adapter->send_lock);
    }
    NdisReleaseSpinLock(&registry->lock);
    return accepted;
}
