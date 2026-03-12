#include "globals.h"


atomic_ulong g_packet_total = 0;
atomic_ulong g_packet_parsed = 0;
atomic_ulong g_ai_log_count = 0;
atomic_ulong g_block_log_count = 0;
// 정책 포인터
// 도메인 정책(해쉬구조체)
DomainPolicy** domain_hash_ptr = NULL;
// 버킷 카운트
size_t domain_bucket_count = 0;   
// 정규표현식(구조체배열)
RegexPolicy* regex_arr_ptr = NULL;
// 정규표현식 갯수(반복문 돌기위함)
int regex_arr_count = 0;


pthread_rwlock_t g_domain_lock = PTHREAD_RWLOCK_INITIALIZER;
pthread_rwlock_t g_regex_lock  = PTHREAD_RWLOCK_INITIALIZER;


// 실제 배열 저장소
// integrated_detection_logs테이블 내용 구조체 배열
DetectionLog block_arr[QUEUE_SIZE];
// fastapi요청 구조체 배열
FastApiReq req_arr[QUEUE_SIZE];
// fastapi결과 구조체 배열
FastApiRes res_arr[QUEUE_SIZE];



// 공용 큐
// block_arr에서 사용가능한 idx목록
IndexQueue free_block_idx_q;
// req_arr,res_arr에서 쓸 idx목록
IndexQueue free_ai_idx_q;


// 작업 대기열 큐
// 차단 로그 작성 
IndexQueue log_work_q;
// fastapi호출
IndexQueue ai_req_q;


/**
* @brief 패킷 처리 정보를 로그로 출력하는 함수
*
* @details
* 현재까지 처리된 패킷 수와 AI 검사 로그 수,
* 차단 로그 수를 문자열로 생성한 후
* write_log() 함수를 통해 로그 파일에 기록한다.
*/
void print_status()
{
    char msg1[64];
    char msg2[64];

    snprintf(msg1, sizeof(msg1), "parsed=%d", g_packet_parsed);
    snprintf(msg2, sizeof(msg2), "ai=%d block=%d",
             g_ai_log_count, g_block_log_count);

    write_log("INFO", msg1, msg2);

}
