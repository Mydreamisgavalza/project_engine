#include "index_queue.h"




/** 
* @brief 초기화용 함수
* @param q 초기화 대상 큐
*
*/
void index_queue_init(IndexQueue* q)
{
    q->head = 0;
    q->tail = 0;
    q->count = 0;

    pthread_mutex_init(&q->lock, NULL);
    pthread_cond_init(&q->not_empty, NULL);
    pthread_cond_init(&q->not_full, NULL);

}


/** 
* @brief 큐에 추가하는 용도
* @param q 추가 대상 큐
* @param value 추가 할려는 값(idx)
*
*/
void index_queue_push(IndexQueue* q, int value)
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
* @brief 큐에서 꺼내는 용도
* @param q 꺼내는 대상 큐
* @return int 꺼낸 값(idx)
*
*/
int index_queue_pop(IndexQueue* q)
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