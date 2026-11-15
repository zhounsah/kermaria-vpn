#ifndef KVP_RX_BATCH_TEST_NDIS_H
#define KVP_RX_BATCH_TEST_NDIS_H
#include "../trial_effect_stubs/ndis.h"
#include <stdio.h>
#define DPFLTR_IHVNETWORK_ID 1
#define DPFLTR_ERROR_LEVEL 0
#define DbgPrintEx(component,level,...) ((void)(component),(void)(level),(void)fprintf(stderr,__VA_ARGS__))
ULONG *KvpTestNbDataOffset(PNET_BUFFER nb);
ULONG *KvpTestNbCurrentMdlOffset(PNET_BUFFER nb);
PMDL *KvpTestNbFirstMdl(PNET_BUFFER nb);
PMDL *KvpTestNbCurrentMdl(PNET_BUFFER nb);
#define NET_BUFFER_DATA_OFFSET(nb) (*KvpTestNbDataOffset(nb))
#define NET_BUFFER_CURRENT_MDL_OFFSET(nb) (*KvpTestNbCurrentMdlOffset(nb))
#define NET_BUFFER_FIRST_MDL(nb) (*KvpTestNbFirstMdl(nb))
#define NET_BUFFER_CURRENT_MDL(nb) (*KvpTestNbCurrentMdl(nb))
#endif
