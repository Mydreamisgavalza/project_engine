#include "policy_reload.h"


static int domain_hash_insert_to(DomainPolicy** table, size_t bucket_count,
                                    const char* domain, const char* policy_id)
{
    uint64_t hash = domain_hash_calc(domain);
    size_t index = hash % bucket_count;

    DomainPolicy* node = (DomainPolicy*)malloc(sizeof(DomainPolicy));
    if (!node)
    {
        return 0;
    }

    strncpy(node->domain, domain, MAX_DOMAIN_LEN - 1);
    node->domain[MAX_DOMAIN_LEN - 1] = '\0';

    strncpy(node->policy_id, policy_id, MAX_POLICY_ID_LEN - 1);
    node->policy_id[MAX_POLICY_ID_LEN - 1] = '\0';

    node->hash_cache = hash;

    // 앞에 붙여서 이어주는 작업
    node->p_next = table[index];
    table[index] = node;
    return 1;
}

static void domain_hash_free_table(DomainPolicy** table, size_t bucket_count)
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

static void regex_free_array(RegexPolicy* arr, int count)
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


static int build_regex_from_db(MYSQL* conn, RegexPolicy** out_arr, int* out_count)
{
    *out_arr = NULL;
    *out_count = 0;

    MYSQL_RES* res = select_db(conn, 
        "select content, policy_id from policy where policy_type = 'REGEX' and is_deleted = False and handling_type = 'block' and is_active = True");
    
    if (!res)
    {
        return 0;
    }

    my_ulonglong row_count = mysql_num_rows(res);

    RegexPolicy* arr = NULL;
    if (row_count > 0)
    {
        arr = (RegexPolicy*)malloc(sizeof(RegexPolicy) * (size_t)row_count);
        if (!arr)
        {
            mysql_free_result(res);
            return 0;
        }
    }

    int idx = 0;
    MYSQL_ROW row;

    while ((row = mysql_fetch_row(res)))
    {
        if (idx >= (int)row_count)
        {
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
            mysql_free_result(res);
            regex_free_array(arr, idx);
            return 0;
        }

        idx++;
    }

    mysql_free_result(res);

    *out_arr = arr;
    *out_count = idx;

    return 1;

}

static int build_domain_from_db(MYSQL* conn, DomainPolicy*** out_table, size_t* out_bucket)
{
    *out_table = NULL;
    *out_bucket = 0;

    size_t bucket_count = BUCKET_COUNT_LEN;

    DomainPolicy** table = (DomainPolicy**)malloc(bucket_count * sizeof(DomainPolicy*));
    if (!table) 
	{
		return 0;
	}

    for (size_t i = 0; i < bucket_count; i++)
    {
		table[i] = NULL;
	}

    MYSQL_RES* res = select_db(conn,
        "SELECT content, policy_id FROM policy WHERE policy_type='DOMAIN' and is_deleted = False and handling_type = 'block' and is_active = True");
    if (!res) 
	{
        free(table);
        return 0;
    }

    MYSQL_ROW row;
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
    return 1;
}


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

    int ok1 = build_regex_from_db(conn, &new_regex, &new_regex_count);
    int ok2 = build_domain_from_db(conn, &new_domain, &new_bucket);

    mysql_close(conn);

    if (!ok1 || !ok2)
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

    // 전역 포인터 스왑 (락은 "짧게")
    // 도메인 먼저 스왑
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