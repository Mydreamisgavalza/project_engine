#include "common.h"
#include "domain_hash.h"

static DomainPolicy** g_hash_table = NULL;
static size_t g_bucket_count = 0;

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
* @brief static으로 생성한 것을 쓰기위한 함수(전역변수 바라보게)
* @param hash_table 전역으로 생성한 hash_table구조체
* @param bucket_count idx를 구하기위해 %연산자를 사용할 bucket_size
*
*/
void domain_hash_set_table(DomainPolicy** hash_table, size_t bucket_count)
{
    g_hash_table = hash_table;
    g_bucket_count = bucket_count;
}



/** 
* @brief 최초 DB에서 가져온 데이터를 hash구조체에 추가하기 위한 함수 
* @param domain DB에서 가져온 도메인값
* @param policy_id DB에서 가져온 policy_id값
*
*/
int domain_hash_insert(const char* domain, const char* policy_id)
{
    if (!g_hash_table || g_bucket_count == 0)
    {
        return 0;
    }

    uint64_t hash = domain_hash_calc(domain);
    size_t index = hash % g_bucket_count;

    DomainPolicy* node = (DomainPolicy*)malloc(sizeof(DomainPolicy));

    // TODO : log에 malloc생성 실패 작성
    if (!node)
    {
        return 0;
    }

    strncpy(node->domain, domain, MAX_DOMAIN_LEN - 1);
    node->domain[MAX_DOMAIN_LEN - 1] = '\0';

    strncpy(node->policy_id, policy_id, MAX_POLICY_ID_LEN - 1);
    node->domain[MAX_POLICY_ID_LEN - 1] = '\0';

    node->hash_cache = hash;

    // hash_table의 앞에 연결 -> 뒤까지 돌면 낭비
    node->p_next = g_hash_table[index];
    g_hash_table[index] = node;
    
    return 1;

}


/** 
* @brief 도메인정책 비교 함수 
* @param domain 패킷캡쳐된 도메인주소
* @param matched_policy_id 차단되면 가져오기위한 포인터
*
*/
int domain_policy_match(const char* domain, const char* matched_policy_id)
{
    if (!g_hash_table || g_bucket_count == 0)
    {
        return 0;
    }

    uint64_t hash = domain_hash_calc(domain);
    size_t index = hash % g_bucket_count;

    DomainPolicy* iter = g_hash_table[index];

    while (iter)
    {
        if (iter->hash_cache == hash && strcmp(iter->domain, domain) == 0)
        {
            strcpy(matched_policy_id, iter->policy_id);
            return 1;
        }
        iter = iter->p_next;
    }

    return 0;
}
