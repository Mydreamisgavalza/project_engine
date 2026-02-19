#include "globals.h"


// 정책 포인터
// 도메인 정책(해쉬구조체)
DomainPolicy** domain_hash_ptr = NULL;
// 정규표현식(구조체배열)
RegexPolicy* regex_arr_ptr = NULL;
// 정규표현식 갯수(반복문 돌기위함)
int regex_arr_count = 0;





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
IndexQueue block_q;
// fastapi호출
IndexQueue ai_req_q;
// fastapi기록
IndexQueue ai_res_q;


// 로그 스레드 wakeup용
extern pthread_mutex_t log_wakeup_mtx = PTHREAD_MUTEX_INITIALIZER;
extern pthread_cond_t log_wakeup_cv = PTHREAD_COND_INITIALIZER;