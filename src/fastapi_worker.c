#include "log.h"
#include "structures.h"
#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>
#include "fastapi_worker.h"
#include "globals.h"
#include "index_queue.h"

struct MemoryStruct {
    char *memory;
    size_t size;
};

static size_t WriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    struct MemoryStruct *mem = (struct MemoryStruct *)userp;

    mem->memory = realloc(mem->memory, mem->size + realsize + 1);
    if(mem->memory == NULL)
        return 0;

    memcpy(&(mem->memory[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->memory[mem->size] = 0;

    return realsize;
}

// FastAPI GET 요청
float get_collect_probability(const char* url) {
    CURL *curl;
    CURLcode res;
    float probability = -1.0;

    curl = curl_easy_init();
    if(curl) {
        struct MemoryStruct chunk = {0};
        char api_url[MAX_URL_LEN + 64];
        snprintf(api_url, sizeof(api_url), "http://127.0.0.1:8000/predict?url=%s", url);

        curl_easy_setopt(curl, CURLOPT_URL, api_url);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&chunk);

        res = curl_easy_perform(curl);

        if(res == CURLE_OK) {
            // 단순 JSON 파싱 (collect_probability만 추출)
            char *pos = strstr(chunk.memory, "\"collect_probability\"");
            if(pos) {
                sscanf(pos, "\"collect_probability\" : %f", &probability);
            }
        }

        free(chunk.memory);
        curl_easy_cleanup(curl);
    }

    return probability;
}

// ---------------- Worker Thread ----------------
void* fastapi_worker(void* arg) {
    while(1) {
        int idx = queue_pop(&ai_req_q); // URL 인덱스 가져오기
        const char* url = req_arr[idx].request_url;

        float score = get_collect_probability(url);

        res_arr[idx].confidence_score = score;
        res_arr[idx].api_status = (score >= 0) ? 1 : 0;
		
		queue_push(&log_work_q, PACK_LOG(LOG_AI, idx));
    }

    return NULL;
}
