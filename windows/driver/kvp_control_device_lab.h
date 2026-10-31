#ifndef KVP_CONTROL_DEVICE_LAB_H
#define KVP_CONTROL_DEVICE_LAB_H
#include "kvp_ndis.h"
#define KVP_IOCTL_CAPS_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_TX_PULL_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
#define KVP_IOCTL_RX_PUSH_LAB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_DATA)
/* Serialiser les appels register/deregister à PASSIVE_LEVEL. La structure et
 * son pilote restent vivants jusqu'au retour du drain de toutes les poignées. */
typedef struct KVP_CONTROL_DEVICE_LAB {
    NDIS_HANDLE registration;
    EX_RUNDOWN_REF handles;
} KVP_CONTROL_DEVICE_LAB;
NDIS_STATUS KvpControlRegisterLab(NDIS_HANDLE driver, KVP_CONTROL_DEVICE_LAB *control);
VOID KvpControlDeregisterLab(KVP_CONTROL_DEVICE_LAB *control);
#endif
