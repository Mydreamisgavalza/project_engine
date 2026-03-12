#include "policy_free.h"


/** 
* @brief 도메인 정책 테이블의 메모리를 해제하는 함수
*
* @details
* 해시 테이블의 각 버킷을 순회하면서 연결 리스트로
* 저장된 DomianPolicy 구조체들을 모두 해제한다.
* 이후 테이블 자체 메모리도 해제한다.
*
* @param table 해제할 DomainPolicy 해시 테이블
* @param bucket_count 해쉬 값의 최대 버킷 사이즈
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
*
* @details
* 배열 RegexPolicy에 저장된 정규식 객체를 순회하면서
* regfree()를이용해 컴파일된 정규식을 해제한 뒤
* 배열 메모리를 해제한다.
*
* @param arr 해제할 RegexPolkcy 배열
* @param count 배열에 저장된 정책 개수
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
