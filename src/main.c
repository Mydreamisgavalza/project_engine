#include "common.h"
#include "index_queue.h"
#include "policy_reload.h"
#include "packet_worker.h"
#include "fastapi_worker.h"
#include "log_worker.h"
#include "policy_worker.h"

volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig)
{
	(void)sig;
	g_stop = 1;
}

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

#define MAX_POLICY_COUNT 100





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


void print_hash_table(DomainPolicy** table, size_t bucket_count)
{
    for (size_t i = 0; i < bucket_count; i++)
    {
        DomainPolicy* node = table[i];
        if (node)
        {
            printf("Bucket %zu:\n", i);
            while (node)
            {
                printf("  Domain: %s, Policy: %s, Hash: %llu\n",
                       node->domain, node->policy_id, node->hash_cache);
                node = node->p_next;
            }
        }
    }
}

int main()
{
	signal(SIGINTm on_sigint);

	policy_load_or_reload();
		
	 
	// 출력
    print_hash_table(domain_hash_ptr, domain_bucket_count);

	// 메모리 해제
    // for (size_t i = 0; i < bucket_count; i++)
	// {
    // 	 DomainPolicy* node = hash_table[i];
       
	//     while (node)
    //     {
    //         DomainPolicy* tmp = node;
	//         node = node->p_next;
    // 	    free(tmp);
    //     }
	// }
	
    //free(hash_table);
	
	init_queues_and_slots();
	pthread_t t_id[THREAD_COUNT];

	// 스레드 생성
	for (int i = 0; i < THREAD_COUNT; i++)
	{
		if(pthread_create(&t_id[i], NULL, thread_table[i].func, NULL) != 0)
		{
			// TODO : 로그로 수정.
			printf("thread create failed : %s\n", thread_table[i].name);
			return 1;
		}
	}
		
	// 스레드 대기 
	// TODO : 추후 처리 필요
	for(int i = 0 ; i < THREAD_COUNT; i++)
    {
		pthread_join(t_id[i], NULL);
	}

	return 0;	

}

