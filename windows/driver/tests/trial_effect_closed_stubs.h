#ifndef KVP_TRIAL_EFFECT_CLOSED_STUBS_H
#define KVP_TRIAL_EFFECT_CLOSED_STUBS_H
/* Older closure-only fixtures have no adapter bridge. Refuse; never invent
 * a typed reservation just to satisfy their link dependency. */
BOOLEAN KvpDriverTrialEffectAcquireLocked(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG kind, KVP_TRIAL_EFFECT_LAB *effect, BOOLEAN *terminal)
{ (void)entry; (void)tuple; (void)number; (void)kind; (void)effect; *terminal=FALSE; return FALSE; }
BOOLEAN KvpDriverTrialEffectCurrentLocked(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, KVP_TRIAL_EFFECT_LAB *effect, BOOLEAN *terminal)
{ (void)entry; (void)tuple; (void)effect; *terminal=FALSE; return FALSE; }
NDIS_STATUS KvpDriverTrialEffectDispose(KVP_TRIAL_EFFECT_LAB *effect)
{ (void)effect; assert(!"closed fixture must not dispose a live typed effect"); return NDIS_STATUS_INVALID_DATA; }
#endif
