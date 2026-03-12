#pragma once
#include "common.h"
#include "globals.h"
#include "index_queue.h"
#include "log.h"
#include <curl/curl.h>

void* fastapi_worker(void* arg);
float get_collect_probability(const char* url);

/**
 * @struct MemoryStruct
 * @brief HTTP 응답 데이터를 저장하기 위한 메모리 구조체
 *
 * libcurl 등의 네트워크 요청에서 수신한 데이터를
 * 동적으로 메모리에 저장하기 위해 사용된다.
 * 수신된 데이터는 memory 버퍼에 저장되고,
 * size에는 현재 저장된 데이터의 크기가 기록된다.
 */
struct MemoryStruct {
    char *memory; 	/**< 수신된 HTTP 응답 데이터를 저장하는 동적 메모리 버퍼 */
    size_t size;	/**< memory 버퍼에 현재까지 저장된 데이터의 총 바이트 크기 */
};
