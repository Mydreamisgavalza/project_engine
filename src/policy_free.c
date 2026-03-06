#include "policy_free.h"



/** 
* @brief 도메인 정책 테이블의 메모리를 해제하는 함수
* @param table 도메인 해쉬 테이블의 주소 값
* @param bucket_count 해쉬 값의 최대 버킷 사이즈
*
*/
void domain_hash_free_table(DomainPolicy** table, size_t bucket_count)
{
    if (!table) 
    {
        return;
    }

    for (size_t i = 0; i < bucket_count; i++)
    {
        DomainPolicy* iter = table[i];
        while (iter)
        {
            DomainPolicy* next = iter->p_next;
            free(iter);
            iter = next;
        }
    }

    free(table);
}


/** 
* @brief 정규표현식 배열 메모리를 해제하는 함수
* @param arr 정규표현식 배열
* @param count 배열의 인덱스 수
*
*/
void regex_free_array(RegexPolicy* arr, int count)
{
    if (!arr)
    {
        return;
    }

    for (int i = 0; i < count; i++)
    {
        regfree(&arr[i].compiled);
    }

    free(arr);
}