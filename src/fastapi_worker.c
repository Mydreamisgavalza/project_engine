#include "fastapi_worker.h"

#define API_URL_EXTRA_LEN 64

/** 
* @brief libcurl의 콜백 함수 
* @param contents 서버로 부터 받은 데이터
* @param size 데이터의 크기
* @param nmemb 데이터의 수
* @param userp 클라이언트가 전달한 데이터
* @return 잘못된 정보 시 0, 아닐 시 처리한 데이터의 크기
*
*/
static size_t WriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    struct MemoryStruct *mem = (struct MemoryStruct *)userp;

    mem->memory = realloc(mem->memory, mem->size + realsize + 1);
    if(mem->memory == NULL)
    { 
        return 0;
    }

    memcpy(&(mem->memory[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->memory[mem->size] = 0;

    return realsize;
}



/** 
* @brief fastapi에 curl요청을 통해 확률을 받아오는 함수 
* @param url 유해 한지 평가할 대상 url
* @return float 확률을 실수 로 반환
*
*/
float get_collect_probability(const char* url) {
    
    CURL *curl;
    CURLcode res;

    // 추후 응답 여부를 위한 최초 -1.0 설정
    float probability = -1.0;

    curl = curl_easy_init();

    if(curl) 
    {
        struct MemoryStruct chunk = {0};
        // url + url 이여서 최대 url길이 + 여유 길이
        char api_url[MAX_URL_LEN + API_URL_EXTRA_LEN];
        
        // get 요청 하기 위한 결합 
        snprintf(api_url, sizeof(api_url), "http://192.168.100.25:8000/predict?url=%s", url);

        // curl핸들러 세팅
        curl_easy_setopt(curl, CURLOPT_URL, api_url);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&chunk);

        // 결과
        res = curl_easy_perform(curl);

        if(res == CURLE_OK) 
        {
            // 단순 JSON 파싱 (collect_probability만 추출)
            char *pos = strstr(chunk.memory, "\"collect_probability\"");
            if(pos) 
            {
                sscanf(pos, "\"collect_probability\" : %f", &probability);
            }
        }

        free(chunk.memory);
        curl_easy_cleanup(curl);
    }

    return probability;
}



// ---------------- Worker Thread ----------------
void* fastapi_worker(void* arg) 
{
    while(1) 
    {
        // 작업 요청가능 큐의 idx 뽑기
        int idx = queue_pop(&ai_req_q); 

        const char* url = req_arr[idx].request_url;

        float score = get_collect_probability(url);


        // 반환 받아온 결과를 담는 작업
        res_arr[idx].confidence_score = score;

        // api의 상태를 확인하기 위한 작업 ( 0 보다 크거나 같을 시 정상 작동 중 )
        res_arr[idx].api_status = (score >= 0) ? 1 : 0;

		queue_push(&log_work_q, PACK_LOG(LOG_AI, idx));
    }

    return NULL;
}
