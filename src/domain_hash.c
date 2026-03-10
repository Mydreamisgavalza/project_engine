#include "domain_hash.h"


/** 
* @brief 도메인에 해쉬값을 계산해주는 함수
* @param str 도메인주소(정책)
* @return uint64_t param으로 들어온 도메인의 hash값
*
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
* @brief 도메인정책 비교 함수 
* @param domain 패킷캡쳐된 도메인주소
* @return 일치하면 해당하는 포인터(policy_name) 없으면 NULL
*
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
