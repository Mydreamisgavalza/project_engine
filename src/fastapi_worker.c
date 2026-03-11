#include "fastapi_worker.h"

#define API_URL_EXTRA_LEN 64

/** 
* @brief libcurl 응답 데이터를 저장하는 콜백 함수이다.
*
* @details
* libcurl에서 서버로부터 받은 데이터를 메모리 버퍼에 이어 붙여
* 저장하는 콜백 함수이다.
* 전달받은 데이터를 realloc으로 확장된 버퍼에 복사하고
* 마지막에 NULL 문자를 추가한다.
*
* @param contents 	서버로부터 받은 데이터
* @param size 		데이터 하나의 크기
* @param nmemb 		전달된 데이터의 개수
* @param userp 		사용자로부터 전달받은 데이터
*
* @return 			성공 시 처리한 데이터의 크기, 메모리 할장 실패 시 0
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
* @brief FastAPI 서버에 요청을 보내 유해 확률을 받아오는 함수이다.
*
* details
* libcurl을 이용해 FastAPI 서버의 /predict API에 GET 요청을 보내고
* 응답을 받은 JSON 데이터에서 collect_probability 값을 추출한다.
*
* 요청 실패 또는 응답 파싱 실패 시 -1.0을 반환한다.
*
* @param url 		유해 여부를 판단할 대상 URL
*
* @return			성공 시 유해확률, 실패 시 -1.0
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
/**
* @brief FastAPI 분석 요청을 처리하는 스레드 함수이다.
*
* @details
* AI 요청 큐(ai_req_q)에서 인덱스를 가져와
* 해당 URL에 대해 FastAPI 서버에 분석 요청을 보내고
* 반환된 확률값을 결과 배열(res_arr)에 저장한다.
*
* 분석이 완료된 작업은 로그 처리 큐(log_work_q)에 전달하여
* 이후 로그 기록 작업이 수행되도록 한다.
*
* @param arg 프로그램으로부터 전달받은 매개변수(현재 전달받은 값은 NULL)
*/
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

		queue_push(&log_work_q, PACK_LOG(LOG_AI, idx));
    }

    return NULL;
}
