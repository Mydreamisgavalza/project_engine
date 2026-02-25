#pragma once
#include "common.h"
#include "globals.h"
#include "index_queue.h"
#include <curl/curl.h>
#include "log.h"

void* fastapi_worker(void* arg);

struct MemoryStruct {
    char *memory;
    size_t size;
};