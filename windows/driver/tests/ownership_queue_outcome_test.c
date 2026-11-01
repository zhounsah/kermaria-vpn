#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void)
{
    KVP_NDIS_QUEUE *queue=KvpNdisQueueCreate();
    UCHAR frame[60], output[60];
    NET_BUFFER nb={sizeof(frame),frame,NULL};
    ULONG length=99;
    assert(queue); memset(frame,0x3c,sizeof(frame)); memset(output,0xa5,sizeof(output));
    assert(KvpNdisQueueTryPop(queue,output,sizeof(output),&length)==KVP_QUEUE_POP_EMPTY && length==0);
    assert(KvpNdisQueuePushNetBuffer(queue,&nb)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueueTryPop(queue,output,59,&length)==KVP_QUEUE_POP_SHORT && length==60);
    assert(queue->count==1 && output[0]==0xa5 && output[59]==0xa5);
    assert(KvpNdisQueueTryPop(queue,output,sizeof(output),&length)==KVP_QUEUE_POP_FRAME && length==60);
    assert(!memcmp(frame,output,60) && queue->count==0);
    KvpNdisQueueClose(queue);
    assert(KvpNdisQueueTryPop(queue,output,sizeof(output),&length)==KVP_QUEUE_POP_CLOSED && length==0);
    assert(KvpNdisQueueTryPop(queue,NULL,0,&length)==KVP_QUEUE_POP_INVALID);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: typed empty/short/frame/closed queue outcomes"); return 0;
}
