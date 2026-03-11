#include "domain_hash.h"


/** 
* @brief 도메인에 문자열의 해시값을 계산하는 함수이다.
*
* @details 
* 정책 도메인을 빠르게 비교하기 위한 목적으로, 
* 전달받은 도메인 문자열을 기반으로 64비트 해시 값을 계산한다.
* 
* @param str	 해시를 계산할 도메인 문자열
*
* @return		 param으로 들어온 도메인의 hash값
*/
uint64_t domain_hash_calc(const char* str)
{
    uint64_t hash = 1469598103934665603ULL;

    while(*str)
    {
        hash ^= (unsigned char)(*str++);
        hash *= 1099511628211ULL;
    }
    return hash;
}



/** 
* @brief 도메인 정책을 비교하는 함수이다. 
*
* @details
* 먼저 도메인의 해시 값을 계산한 뒤 연결리스트를 순회하면서
* 해시 값과 문자열을 비교한다. 일치하는 도메인이 발견되면
* 해당 정책 이름을 반환한다.
*
* @param domain 	패킷에서 추출한 도메인 문자열
* @param content 	매칭된 도메인을 저장할 버퍼
*
* @return 			
* 일치하는 정책이 존재 시 정책 이름,
* 일치하는 정책이  없을 시 NULL
*/
const char* domain_policy_match(const char* domain, char* content)
{
    // NULL 일 시 즉시 리턴
    if (!domain)
    {
        return NULL;
    }


    pthread_rwlock_rdlock(&g_domain_lock);

    // 정책 값이 없으면 리턴
    if (domain_bucket_count == 0 || domain_hash_ptr == NULL) 
    {
        pthread_rwlock_unlock(&g_domain_lock);
        return NULL;
    }

    const char* result = NULL;

    uint64_t hash = domain_hash_calc(domain);
    size_t index = (size_t)(hash % domain_bucket_count);

    DomainPolicy* iter = domain_hash_ptr[index];

    // 해쉬 테이블 순환 비교
    while (iter)
    {
        if (iter->hash_cache == hash && strcmp(iter->domain, domain) == 0)
        {
            result = iter->policy_name;
            strncpy(content, iter->domain, MAX_REGEX_LEN - 1);
            content[MAX_REGEX_LEN - 1] = '\0';
            break;
        }
        iter = iter->p_next;
    }

    pthread_rwlock_unlock(&g_domain_lock);

    return result;
}
