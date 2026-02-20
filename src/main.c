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

#define MAX_POLICY_COUNT 100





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

	RegexPolicy policies[MAX_POLICY_COUNT];
	int policy_count = 0;
	
	MYSQL* conn = connect_db();

	MYSQL_RES* res = select_db(conn, "SELECT content, policy_id FROM policy where policy_type = '정규표현식'");

	if (res)
	{
	    MYSQL_ROW row;

	    while ((row = mysql_fetch_row(res)))
	    {
    	    if (policy_count >= MAX_POLICY_COUNT)
        	    break;

	        // NULL 체크
	        if (row[0])
    	        strncpy(policies[policy_count].pattern,
        	            row[0], MAX_REGEX_LEN - 1);

	        if (row[1])
    	        strncpy(policies[policy_count].policy_id,
        	            row[1], MAX_POLICY_ID_LEN - 1);

    	    policy_count++;
	    }

    	mysql_free_result(res);
	}
	
	for( int i=0 ; i<policy_count ; i++ )
	{
			printf("id = %s, value = %s\n", policies[i].policy_id, policies[i].pattern);
	}

    	// 1. 해시 테이블 생성 (malloc 사용)
	    size_t bucket_count = BUCKET_COUNT_LEN;
    	DomainPolicy** hash_table = (DomainPolicy**)malloc(bucket_count * sizeof(DomainPolicy*));
	    if (!hash_table)
    	{
        	printf("Failed to allocate hash table\n");
        	return 1;
	    }

    	// malloc 후 NULL로 초기화
	    for (size_t i = 0; i < bucket_count; i++)
    	    hash_table[i] = NULL;

	    // 2. 전역 포인터 설정
    	domain_hash_set_table(hash_table, bucket_count);

	    // 3. 데이터 삽입
		res = select_db(conn, "SELECT content, policy_id FROM policy where policy_type = '도메인'");
		if (res)
		{
	    	MYSQL_ROW row;
			char temp_domain[MAX_DOMAIN_LEN];
			char temp_policy_id[MAX_POLICY_ID_LEN];
		    while ((row = mysql_fetch_row(res)))
		    {
    		    if (policy_count >= MAX_POLICY_COUNT)
        		    break;

		        // NULL 체크
		        if (row[0])
    		        strncpy(temp_domain,
        		            row[0], MAX_REGEX_LEN - 1);

		        if (row[1])
    		        strncpy(temp_policy_id,
        		            row[1], MAX_POLICY_ID_LEN - 1);
				domain_hash_insert(temp_domain, temp_policy_id);

	    	    policy_count++;
		    }

	    	mysql_free_result(res);
		}	
	    // 4. 출력
    	print_hash_table(hash_table, bucket_count);

	    // 5. 메모리 해제
    	for (size_t i = 0; i < bucket_count; i++)
	    {
    	    DomainPolicy* node = hash_table[i];
        	while (node)
        	{
            	DomainPolicy* tmp = node;
	            node = node->p_next;
    	        free(tmp);
        	}
	    }
    	free(hash_table);
		close_db(conn);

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

		for(int i = 0 ; i < THREAD_COUNT; i++)
    	{
			pthread_join(t_id[i], NULL);
		}
	    	return 0;	

	}
