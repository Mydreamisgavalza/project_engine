#include "common.h"
#include "index_queue.h"
#include "policy_reload.h"
#include "packet_worker.h"
#include "fastapi_worker.h"
#include "log_worker.h"
#include "policy_worker.h"
#include "app_log.h"
#include "policy_free.h"

typedef struct {
	const char* name;
	void* (*func)(void*);
} ThreadEntry;

ThreadEntry thread_table[] = {
	{"packet",  packet_worker},
	{"fastapi", fastapi_worker},
	{"log", log_worker},
	{"policy", policy_worker}
};

#define THREAD_COUNT (sizeof(thread_table)/sizeof(thread_table[0]))




/** 
* @brief main.c 내부에서만 사용할 공용큐초기화 및 슬롯(작업가능한인덱스)추가하는 함수
*
*/
static void init_queues_and_slots(void)
{
	queue_init(&free_block_idx_q);
	queue_init(&free_ai_idx_q);
	queue_init(&log_work_q);
	queue_init(&ai_req_q);
	

	for (int i = 0; i < QUEUE_SIZE; i++)
	{
		queue_push(&free_block_idx_q, i);
		queue_push(&free_ai_idx_q, i);
	}
}


/**
 * @mainpage detection_engine
 *
 * detection_engine 프로젝트 설명
 *
 * - 패킷 캡처
 * - HTTP 파싱
 * - 정책 검사
 * - AI 분석
 * - 차단 처리
 *
 */
int main()
{

	// 엔진 부팅 후 정책 로드
	policy_load_or_reload();
	
	// 엔진 부팅 후 공용 큐 초기화 및 채우는 작업
	init_queues_and_slots();

	// 스레드 구조체배열 
	pthread_t t_id[THREAD_COUNT];

	// 스레드 생성
	for (int i = 0; i < THREAD_COUNT; i++)
	{
		if(pthread_create(&t_id[i], NULL, thread_table[i].func, NULL) != 0)
		{
			write_log("ERROR", "thread create failed, thread name : ", thread_table[i].name);  
			return 1;
		}
		else
		{
			write_log("INFO", "thread create success, thread name : ", thread_table[i].name);  
		}
	}
		

	for(int i = 0 ; i < THREAD_COUNT; i++)
    {
		pthread_join(t_id[i], NULL);
	}

	domain_hash_free_table(domain_hash_ptr, domain_bucket_count);
	regex_free_array(regex_arr_ptr, regex_arr_count);

	return 0;	

}

