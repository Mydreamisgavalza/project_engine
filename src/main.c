#include "common.h"
#include "index_queue.h"
#include "policy_reload.h"
#include "packet_worker.h"
#include "fastapi_worker.h"
#include "log_worker.h"
#include "policy_worker.h"
#include "app_log.h"
#include "policy_free.h"

/**
* @struct ThreadEntry
* @brief 스레드 이름과 실행 함수를 매핑하기 위한 구조체
* 프로그램에서 생성되는 스레드의 정보를 관리하기 위해 사용된다.
* 각 스레드의 이름과 해당 스레드가 실행할 함수 포인터를 저장한다.
*/
typedef struct {
	const char* name;		/**< 스레드 이름 */
	void* (*func)(void*);	/**< 스레드에서 실행될 함수 포인터 */
} ThreadEntry;

ThreadEntry thread_table[] = {
	{"packet",  packet_worker},
	{"fastapi", fastapi_worker},
	{"log", log_worker},
	{"policy", policy_worker}
};

#define THREAD_COUNT (sizeof(thread_table)/sizeof(thread_table[0]))

/**
 * @brief 작업 큐와 인덱스 슬롯을 초기화하는 함수
 *
 * 프로그램에서 사용하는 큐들을 초기화하고,
 * 블록 로그와 AI 요청에 사용할 인덱스를 큐에 미리 채워 넣는다.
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

