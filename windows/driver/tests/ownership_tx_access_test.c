#include "ndis_send_lab.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static UCHAR first_bytes[1518], second_bytes[1518], output[1518];
static NET_BUFFER second={.length=60,.data=second_bytes,.next=NULL};
static NET_BUFFER first={.length=60,.data=first_bytes,.next=NULL};
static NET_BUFFER_LIST list={.first=&first,.next=NULL,.status=0};
static void no_effect(KVP_NDIS_QUEUE *queue, NDIS_STATUS expected)
{
    assert(KvpNdisQueuePushNbl(queue,&list)==expected);
    assert(queue->count==0 && queue->staging==0);
}
int main(void)
{
    KVP_NDIS_QUEUE *queue=KvpNdisQueueCreate();
    ULONG length, i;
    assert(queue); first_bytes[12]=0x08; first_bytes[13]=0x00;
    second_bytes[12]=0x08; second_bytes[13]=0x06;
    first.length=13; no_effect(queue,NDIS_STATUS_INVALID_LENGTH);
    first.length=14;
    assert(KvpNdisQueuePushNbl(queue,&list)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue,output,sizeof(output),&length)==NDIS_STATUS_SUCCESS && length==60);
    for(i=14;i<60;++i) assert(output[i]==0);
    first.length=1514;
    assert(KvpNdisQueuePushNbl(queue,&list)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue,output,sizeof(output),&length)==NDIS_STATUS_SUCCESS && length==1514);
    for(i=1515;i<=1518;++i) { first.length=i; no_effect(queue,NDIS_STATUS_INVALID_LENGTH); }
    first.length=60;
    first_bytes[12]=0; first_bytes[13]=46; /* IEEE 802.3 LLC length field */
    assert(KvpNdisQueuePushNbl(queue,&list)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue,output,sizeof(output),&length)==NDIS_STATUS_SUCCESS && output[12]==0 && output[13]==46);
    first_bytes[12]=0x81; first_bytes[13]=0;
    no_effect(queue,NDIS_STATUS_NOT_SUPPORTED);
    assert(KvpNdisQueuePushNetBuffer(queue,&first)==NDIS_STATUS_NOT_SUPPORTED && queue->count==0);
    first_bytes[12]=0x88; first_bytes[13]=0xa8; no_effect(queue,NDIS_STATUS_NOT_SUPPORTED);
    first_bytes[12]=0x08; first_bytes[13]=0x00;
    first.next=&second; second_bytes[12]=0x81; second_bytes[13]=0;
    no_effect(queue,NDIS_STATUS_NOT_SUPPORTED); /* second NB rejects the entire NBL */
    second_bytes[12]=0x08; second_bytes[13]=0x06;
    assert(KvpNdisQueuePushNbl(queue,&list)==NDIS_STATUS_SUCCESS && queue->count==2);
    assert(KvpNdisQueuePop(queue,output,sizeof(output),&length)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue,output,sizeof(output),&length)==NDIS_STATUS_SUCCESS);
    first.next=NULL;
    list.test_info[Ieee8021QNetBufferListInfo]=(PVOID)(uintptr_t)1;
    no_effect(queue,NDIS_STATUS_NOT_SUPPORTED);
    assert(KvpNdisEnqueueSingleNbl(queue,&list,1)==NDIS_STATUS_NOT_SUPPORTED && queue->count==0);
    list.test_info[Ieee8021QNetBufferListInfo]=NULL;
    list.test_info[TcpIpChecksumNetBufferListInfo]=(PVOID)(uintptr_t)1; /* IPv4 marker alone */
    assert(KvpNdisQueuePushNbl(queue,&list)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue,output,sizeof(output),&length)==NDIS_STATUS_SUCCESS);
    for(i=4;i<=16;i*=2) {
        list.test_info[TcpIpChecksumNetBufferListInfo]=(PVOID)(uintptr_t)i;
        no_effect(queue,NDIS_STATUS_NOT_SUPPORTED);
    }
    list.test_info[TcpIpChecksumNetBufferListInfo]=NULL;
    for(i=TcpLargeSendNetBufferListInfo;i<=UdpSegmentationOffloadInfo;++i) {
        list.test_info[i]=(PVOID)(uintptr_t)1;
        no_effect(queue,NDIS_STATUS_NOT_SUPPORTED);
        list.test_info[i]=NULL;
    }
    assert(KvpNdisEnqueueSingleNbl(queue,&list,1)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue,output,sizeof(output),&length)==NDIS_STATUS_SUCCESS);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: TX 1514, standard VLAN/OOB refusals, metadata and atomic NBL"); return 0;
}
