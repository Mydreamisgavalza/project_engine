#pragma once
#include "common.h"
#include "globals.h"
#include "index_queue.h"
#include "log.h"
#include <curl/curl.h>

void* fastapi_worker(void* arg);
float get_collect_probability(const char* url);

struct MemoryStruct {
    char *memory;
    size_t size;
};