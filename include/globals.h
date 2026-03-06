#pragma once

#include "common.h"


// 정책 포인터
// 도메인 정책(해쉬구조체)
extern DomainPolicy** domain_hash_ptr;
// 버킷카운트
extern size_t domain_bucket_count;
// 정규표현식(구조체배열)
extern RegexPolicy* regex_arr_ptr;
// 정규표현식 갯수(반복문 돌기위함)
extern int regex_arr_count;


extern pthread_rwlock_t g_domain_lock;
extern pthread_rwlock_t g_regex_lock;


// 실제 배열 저장소
// integrated_detection_logs테이블 내용 구조체 배열
extern DetectionLog block_arr[QUEUE_SIZE];
// fastapi요청 구조체 배열
extern FastApiReq req_arr[QUEUE_SIZE];
// fastapi결과 구조체 배열
extern FastApiRes res_arr[QUEUE_SIZE];



// 공용 큐
// block_arr에서 사용가능한 idx목록
extern IndexQueue free_block_idx_q;
// req_arr,res_arr에서 쓸 idx목록
extern IndexQueue free_ai_idx_q;


// 작업 대기열 큐
// 차단 로그 작성 
extern IndexQueue log_work_q;
// fastapi호출
extern IndexQueue ai_req_q;



// 로그 스레드 wakeup용
extern pthread_mutex_t log_wakeup_mtx;
extern pthread_cond_t log_wakeup_cv;


// 패킷 처리량 테스트 용
#include <stdatomic.h>

extern atomic_ulong g_packet_total;
extern atomic_ulong g_packet_parsed;
extern atomic_ulong g_ai_log_count;
extern atomic_ulong g_block_log_count;  

void print_stats();