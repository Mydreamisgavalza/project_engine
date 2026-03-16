#include "index_queue.h"

/**
* @brief 작업 큐를 초기화하는 함수
*
* @details 
* 최초에 작업용 큐 구조체가 가진
* 멤버를 0 과 NULL로 준비하는 과정
*
* @param q 초기화 대상 큐
*/
void queue_init(IndexQueue* q)
{
    q->head = 0;
    q->tail = 0;
    q->count = 0;

    pthread_mutex_init(&q->lock, NULL);
    pthread_cond_init(&q->not_empty, NULL);
    pthread_cond_init(&q->not_full, NULL);

}


/** 
* @brief 큐에 데이터를 추가하는 함수
*
* @details
* 큐가 가득 찬 경우 대기하며, 공간이 생기면 값을 추가한 뒤 
* not_empty 조건 변수를 통해 대기 중인 스레드에 신호를 보낸다.
*
* 멀티스레드 환경에서 안전하게 동작하도록
* mutex를 사용하여 큐 접근을 보호한다.
*
* @param 	q 작업을 추가할 IndexQueue 구조체 포인터
* @param 	value 큐에 추가할 값
*
*/
void queue_push(IndexQueue* q, int value)
{
    pthread_mutex_lock(&q->lock);

    while (q->count == QUEUE_SIZE)
    {
        pthread_cond_wait(&q->not_full, &q->lock);
    }

    q->data[q->tail] = value;
    q->tail = (q->tail + 1) % QUEUE_SIZE;
    q->count++;

    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);

}



/** 
* @brief 큐에서 데이터를 가져오는 함수
*
* @details
* 큐에 저장된 값을 하나 꺼내 반환한다.
* 큐가 비어있는 경우 대기하며, 값이 추가되면 데이터를 꺼낸 뒤
* not_full 조건 변수를 통해 대기 중인 스레드에 신호를 보낸다.
*
* @param 	q 데이터를 꺼낼 IndexQueue 구조체 포인터
* @return 	큐에서 꺼낸 값
*/
int queue_pop(IndexQueue* q)
{
    pthread_mutex_lock(&q->lock);

    while (q->count == 0)
        pthread_cond_wait(&q->not_empty, &q->lock);

    int value = q->data[q->head];
    q->head = (q->head + 1) % QUEUE_SIZE;
    q->count--;

    pthread_cond_signal(&q->not_full);
    pthread_mutex_unlock(&q->lock);

    return value;
}
