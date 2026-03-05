#pragma once
#include "common.h"

#define MAX_DOMAIN_LEN 256
#define MAX_POLICY_ID_LEN 32
#define MAX_METHOD_LEN 8
#define MAX_URL_LEN 2048
#define MAX_QUERY_LEN 1024
#define QUEUE_SIZE 1024
#define MAX_REGEX_LEN 2048
#define BUCKET_COUNT_LEN 256




// 도메인 정책의 데이터를 저장할 해쉬 구조체
typedef struct DomainPolicy{
    // 유해 도메인 정책
    char domain[MAX_DOMAIN_LEN];
    // policy_table에 도메인 주소에 해당하는 policy_id
    char policy_id[MAX_POLICY_ID_LEN];
    // strcmp를 최소화 하기위한 hash값 (p_next로 이동하면서 domain이 아닌 hash_cache로 비교 -> 일치하면 도메인으로 최종 strcmp한번만)
    uint64_t hash_cache;
    // 다음 노드를 가르킬 포인터 주소
    struct DomainPolicy* p_next;
} DomainPolicy;






// 정규표현식 정책의 데이터를 저장할 구조체 -> 배열로 만들예정
typedef struct RegexPolicy {
    char pattern[MAX_REGEX_LEN];   
    char policy_id[MAX_POLICY_ID_LEN];
    regex_t compiled;
} RegexPolicy;






// integrated_detection_logs테이블에 기록할 구조체 -> 배열로 만들예정
typedef struct DetectionLog {
    // 클라이언트 ip
    uint32_t client_ip;
    // 도착지 포트번호
    uint32_t dst_port;
    // policy_table에 도메인 주소에 해당하는 policy_id
    char policy_id[MAX_POLICY_ID_LEN];
    // 요청 메서드
    char http_method[MAX_METHOD_LEN];
    // 차단된 도메인 주소
    char domain[MAX_DOMAIN_LEN];
    // 요청 시도한 url
    char request_url[MAX_URL_LEN];
    // 요청 시도한 쿼리스트링 
    char query_string[MAX_QUERY_LEN];
} DetectionLog;





// 공용 큐 5개필요 (integrated_detection_logs빈슬롯,ai_analysis_result빈슬롯,integrated_detection_logs기록, ai_analysis_result기록, fastapi요청 )
typedef struct {
    // 큐의 크기
    int data[QUEUE_SIZE];
    // 원형큐의 head
    int head;
    // 원형큐의 tail
    int tail;
    // 큐가 비었는지 꽉찼는지 확인하기 쉬운용도 -> count == 0 (비어있음), count == QUEUE_SIZE(꽉참)
    int count;

    // mutex lock 키
    pthread_mutex_t lock;
    // 비어있지 않은 pthread_cond_signal() 용 변수
    pthread_cond_t not_empty;
    // 꽉차지 않은 pthread_cond_signal() 용 변수
    pthread_cond_t not_full;

} IndexQueue;





// fastapi요청 슬롯 -> 배열로 만들예정
typedef struct {
    char domain[MAX_DOMAIN_LEN];
    char request_url[MAX_URL_LEN];
} FastApiReq;




// fastapi결과 슬롯 -> 배열로 만들예정
typedef struct FastApiRes {
    float confidence_score;   // DB NOT NULL
    int api_status;           // 0=Fail , 1=OK
} FastApiRes;


typedef struct {
    uint32_t src_ip;
    uint16_t dst_port;
    char method[MAX_METHOD_LEN];
    char domain[MAX_DOMAIN_LEN];
    char url[MAX_URL_LEN];
    char query[MAX_QUERY_LEN];
} ParserPacket;
