#ifndef KVP_CONTROL_DEVICE_LAB_H
#define KVP_CONTROL_DEVICE_LAB_H
#include "kvp_ndis.h"
/* Implemented in the ntifs-only security unit. Keep ndis.h and ntifs.h out
 * of the same translation unit: WDK defines opaque process types differently. */
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp);
#define KVP_IOCTL_CAPS_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_TX_PULL_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_RX_PUSH_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_DATA)
/* Serialiser à PASSIVE_LEVEL ; stockage statique vivant jusqu'à déchargement.
 * Une seule tentative d'enregistrement par durée de vie du pilote. */
typedef struct KVP_CONTROL_DEVICE_LAB {
    NDIS_HANDLE registration;
    EX_RUNDOWN_REF dispatches;
    NDIS_SPIN_LOCK file_lock;
} KVP_CONTROL_DEVICE_LAB;
NDIS_STATUS KvpControlRegisterLab(NDIS_HANDLE driver, KVP_CONTROL_DEVICE_LAB *control);
VOID KvpControlDeregisterLab(KVP_CONTROL_DEVICE_LAB *control);
#endif
