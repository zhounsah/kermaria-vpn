#ifndef KVP_NOTIFICATION_LAB_H
#define KVP_NOTIFICATION_LAB_H
/* Include after the platform kernel types; separate TU from NDIS. */
VOID KvpEventSignalLab(PVOID event);
VOID KvpEventResetLab(PVOID event);
VOID KvpEventReleaseLab(PVOID event);
LONG KvpEventReferenceLab(ULONG64 handle, PVOID *event);
#endif
