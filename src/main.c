#include "common.h"
#include "database_manager.h"
#include "globals.h"
#include "index_queue.h"
#include "domain_hash.h"

#include "packet_worker.h"
#include "fastapi_worker.h"
#include "log_worker.h"
#include "policy_worker.h"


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
	queue_init(&block_q);
	queue_init(&ai_req_q);
	queue_init(&ai_res_q);

	for (int i = 0; i < QUEUE_SIZE; i++)
	{
		queue_push(&free_block_idx_q, i);
		queue_push(&free_ai_idx_q, i);
	}
}





int main()
{
	MYSQL* conn = connect_db();
	close_db(conn);

	init_queues_and_slots();

	pthread_t t_id[THREAD_COUNT];
	// 스레드 생성
	for (int i = 0; i < THREAD_COUNT; i++)
	{
		if(pthread_create(&t_id[i], NULL, thread_table[i].func, NULL) != 0)
		{
			// TODO : 로그로 수정
			printf("thread create failed : %s\n", thread_table[i].name);
			return 1;
		}
	}

	for(int i = 0 ; i < THREAD_COUNT; i++)
    {
		pthread_join(t_id[i], NULL);
	}

	return 0;
}
