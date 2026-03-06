#include "policy_reload.h"

/** 
* @brief 이미 있는 도메인 해쉬 테이블에 추가하는 함수
* @param table 도메인 정책 해쉬 테이블
* @param bucket_count 해쉬값을 넣을 배열의 갯수
* @param domain 도메인 주소
* @param policy_id 정책 아이디
* @return int 성공 시 SUCCESS, 실패 시 FAIL 
*
*/
static int domain_hash_insert_to(DomainPolicy** table, size_t bucket_count,
                                    const char* domain, const char* policy_id)
{   
    // 해쉬 값 추출
    uint64_t hash = domain_hash_calc(domain);
    size_t index = hash % bucket_count;

    DomainPolicy* node = (DomainPolicy*)malloc(sizeof(DomainPolicy));
    if (!node)
    {
        write_log("ERROR", "malloc() failed :","node");
        return FAIL;
    }

    strncpy(node->domain, domain, MAX_DOMAIN_LEN - 1);
    node->domain[MAX_DOMAIN_LEN - 1] = '\0';

    strncpy(node->policy_id, policy_id, MAX_POLICY_ID_LEN - 1);
    node->policy_id[MAX_POLICY_ID_LEN - 1] = '\0';

    node->hash_cache = hash;

    // 앞에 붙여서 이어주는 작업 
    node->p_next = table[index];
    table[index] = node;

    return SUCCESS;
}


/** 
* @brief 데이터베이스로 부터 정규표현식 정책을 배열에 추가하는 함수
* @param conn 데이터베이스 연결 객체
* @param out_arr 반환할 배열 주소
* @param out_count 반환할 배열 인덱스 ( 정규표현식 갯수 )
* @return int 성공 시 SUCCESS, 실패 시 FAIL 
*
*/
static int build_regex_from_db(MYSQL* conn, RegexPolicy** out_arr, int* out_count)
{
    *out_arr = NULL;
    *out_count = 0;

    // 정규표현식의 값과 아이디를 뽑아오는 함수 ( 실제 적용 중인 정책 )
    MYSQL_RES* res = select_db(conn, 
        "select content, policy_id from policy where policy_type = 'REGEX' and is_deleted = False and handling_type = 'block' and is_active = True");
    
    if (!res)
    {
        write_log("INFO", "select failed :","REGEX");
        return FAIL;
    }

    my_ulonglong row_count = mysql_num_rows(res);

    RegexPolicy* arr = NULL;

    // 갯수 만큼 생성
    if (row_count > 0)
    {
        arr = (RegexPolicy*)malloc(sizeof(RegexPolicy) * (size_t)row_count);
        if (!arr)
        {
            write_log("ERROR", "malloc() failed :","REGEX");
            mysql_free_result(res);
            return FAIL;
        }
    }

    int idx = 0;
    MYSQL_ROW row;

    // 추후 컴파일을 안하고도 비교하기 위한 작업 ( 미리 컴파일 해둠 ) 
    while ((row = mysql_fetch_row(res)))
    {
        if (idx >= (int)row_count)
        {   
            write_log("INFO", "arr_count over", NULL);
            break;
        }
        memset(&arr[idx], 0, sizeof(RegexPolicy));

        if (row[0])
        {
            strncpy(arr[idx].pattern, row[0], MAX_REGEX_LEN - 1);
            arr[idx].pattern[MAX_REGEX_LEN - 1] = '\0';
        }
        if (row[1]) 
        {
            strncpy(arr[idx].policy_id, row[1], MAX_POLICY_ID_LEN - 1);
            arr[idx].policy_id[MAX_POLICY_ID_LEN - 1] = '\0';
        } 

        if (regcomp(&arr[idx].compiled, arr[idx].pattern, REG_EXTENDED) != 0)
        {
            continue;
        }

        idx++;
    }

    mysql_free_result(res);

    *out_arr = arr;
    *out_count = idx;

    return SUCCESS;

}


/** 
* @brief 데이터베이스로 부터 도메인 정책을 해쉬 테이블에 추가하는 함수
* @param conn 데이터베이스 연결 객체
* @param out_table 반환할 테이블 주소
* @param out_bucket 반환할 테이블 최대 인덱스 ( 도메인 해쉬 테이블 갯수 )
* @return int 성공 시 SUCCESS, 실패 시 FAIL 
*
*/
static int build_domain_from_db(MYSQL* conn, DomainPolicy*** out_table, size_t* out_bucket)
{
    *out_table = NULL;
    *out_bucket = 0;

    size_t bucket_count = BUCKET_COUNT_LEN;

    // 미리 정해둔 버킷 카운트 만큼의 갯수 생성
    DomainPolicy** table = (DomainPolicy**)malloc(bucket_count * sizeof(DomainPolicy*));
    if (!table) 
	{
        write_log("ERROR", "malloc() failed :","DOMAIN");
		return FAIL;
	}

    // 초기화
    for (size_t i = 0; i < bucket_count; i++)
    {
		table[i] = NULL;
	}

    // 정책 테이블로 부터 도메인값과 아이드 추출 ( 적용 중인 정책 )
    MYSQL_RES* res = select_db(conn,
        "SELECT content, policy_id FROM policy WHERE policy_type='DOMAIN' and is_deleted = False and handling_type = 'block' and is_active = True");
    
    if (!res) 
	{   
        write_log("INFO", "select failed :","REGEX");
        free(table);
        return FAIL;
    }

    MYSQL_ROW row;
    
    // 값이 있는 경우 추가
    while ((row = mysql_fetch_row(res)))
    {
        if (row[0] && row[1]) 
		{
            domain_hash_insert_to(table, bucket_count, row[0], row[1]);
        }
    }

    mysql_free_result(res);

    *out_table = table;
    *out_bucket = bucket_count;

    return SUCCESS;
}

/** 
* @brief 정책을 최초 불러오거나 도중에 바꾸는 함수
*
*/
void policy_load_or_reload(void)
{  
    MYSQL* conn = connect_db();
    
    if (!conn) {
        return;
    }

    // 새 정책셋을 지역변수로 생성
    RegexPolicy* new_regex = NULL;
    int new_regex_count = 0;

    DomainPolicy** new_domain = NULL;
    size_t new_bucket = 0;

    int regex_result = build_regex_from_db(conn, &new_regex, &new_regex_count);
    int domain_result = build_domain_from_db(conn, &new_domain, &new_bucket);

    close_db(conn);
    

    // 둘중 하나라도 실패 하면 새로운 정책 메모리 정리 
    if (!regex_result || !domain_result)
    {
        // 새로 만든 것만 정리
        if (new_regex)  
        {
            regex_free_array(new_regex, new_regex_count);
        }
        if (new_domain)
        {
            domain_hash_free_table(new_domain, new_bucket);
        }
        return;
    }

    // 전역 포인터 스왑 
    pthread_rwlock_wrlock(&g_domain_lock);
    DomainPolicy** old_domain = domain_hash_ptr;
    size_t old_bucket = domain_bucket_count;

    domain_hash_ptr = new_domain;
    domain_bucket_count = new_bucket;
    pthread_rwlock_unlock(&g_domain_lock);

    // 정규 스왑
    pthread_rwlock_wrlock(&g_regex_lock);
    RegexPolicy* old_regex = regex_arr_ptr;
    int old_count = regex_arr_count;

    regex_arr_ptr = new_regex;
    regex_arr_count = new_regex_count;
    pthread_rwlock_unlock(&g_regex_lock);

    // 기존거 해제
    domain_hash_free_table(old_domain, old_bucket);
    regex_free_array(old_regex, old_count);

}