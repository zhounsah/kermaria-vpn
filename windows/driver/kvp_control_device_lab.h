#ifndef KVP_CONTROL_DEVICE_LAB_H
#define KVP_CONTROL_DEVICE_LAB_H
#include "kvp_ndis.h"
#include "kvp_instance_registry_lab.h"
/* Implemented in the ntifs-only security unit. Keep ndis.h and ntifs.h out
 * of the same translation unit: WDK defines opaque process types differently. */
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp);
#define KVP_IOCTL_CAPS_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_TX_PULL_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_RX_PUSH_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_DATA)
#define KVP_IOCTL_INSTANCE_QUERY_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_BIND_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_WRITE_DATA)
#define KVP_IOCTL_INSTANCE_IDENTITY_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_SESSION_ACTIVATE_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_WRITE_DATA)
#define KVP_IOCTL_SESSION_RENEW_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_WRITE_DATA)
#define KVP_IOCTL_SESSION_REVOKE_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_WRITE_DATA)
#define KVP_IOCTL_READINESS_V1_TRIAL_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_WRITE_DATA)
/* Serialiser à PASSIVE_LEVEL ; stockage statique vivant jusqu'à déchargement.
 * Une seule tentative d'enregistrement par durée de vie du pilote. */
typedef struct KVP_CONTROL_DEVICE_LAB {
    NDIS_HANDLE registration;
    EX_RUNDOWN_REF dispatches;
    NDIS_SPIN_LOCK file_lock;
    KVP_INSTANCE_REGISTRY_LAB *registry;
} KVP_CONTROL_DEVICE_LAB;
NDIS_STATUS KvpControlRegisterLab(NDIS_HANDLE driver, KVP_CONTROL_DEVICE_LAB *control);
/* The supplied registry must outlive this control object and every file
 * callback, including CLOSE after deregistration. */
NDIS_STATUS KvpControlRegisterWithRegistryLab(NDIS_HANDLE driver,
    KVP_CONTROL_DEVICE_LAB *control, KVP_INSTANCE_REGISTRY_LAB *registry);
VOID KvpControlDeregisterLab(KVP_CONTROL_DEVICE_LAB *control);
#endif
