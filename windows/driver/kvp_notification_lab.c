/* LAB_ONLY: object manager handle validation is restricted to user mode. */
#include <ntifs.h>
#include "kvp_notification_lab.h"
VOID KvpEventSignalLab(PVOID event) { KeSetEvent((PKEVENT)event, IO_NO_INCREMENT, FALSE); }
VOID KvpEventResetLab(PVOID event) { KeResetEvent((PKEVENT)event); }
VOID KvpEventReleaseLab(PVOID event) { ObDereferenceObject(event); }
LONG KvpEventReferenceLab(ULONG64 handle, PVOID *event)
{
    if (!event) return STATUS_INVALID_PARAMETER;
    *event = NULL;
#if defined(_WIN64)
    return ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)handle, EVENT_MODIFY_STATE,
        *ExEventObjectType, UserMode, event, NULL);
#else
    if (handle > (ULONG64)(ULONG_PTR)-1) return STATUS_INVALID_HANDLE;
    return ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)handle, EVENT_MODIFY_STATE,
        *ExEventObjectType, UserMode, event, NULL);
#endif
}
