// 로그 스레드 용 타입 지정 매크로
// 로그 작업 큐에 넣을때 매크로 사용 

#ifndef LOG_H
#define LOG_H

typedef enum {
    LOG_BLOCK = 1, // queue_push 할때 
    LOG_AI    = 2
} LogType;

#define PACK_LOG(type, idx)   (((type) << 24) | ((idx) & 0x00FFFFFF))
#define UNPACK_TYPE(x)        (((x) >> 24) & 0xFF)
#define UNPACK_IDX(x)         ((x) & 0x00FFFFFF)

#endif