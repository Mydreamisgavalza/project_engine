#include "regex_arr.h"

/** 
* @brief 매개변수로 들어온 url패턴이 정규표현식에 부합한지 찾는 함수
* @param url 패킷캡쳐된 url주소
* @return 일치하면 해당하는 포인터(policy_name) 없으면 NULL
*
*/
const char* regex_policy_match(const char* url, char* content)
{
    // url NULL 일 시 즉시 리턴
    if (!url)
    {
        return NULL;
    }

    pthread_rwlock_rdlock(&g_regex_lock);

    const char* result = NULL;
    
    // 컴파일 된 정규표현식과 비교
    for (int i = 0; i < regex_arr_count; i++)
    {
        if (regexec(&regex_arr_ptr[i].compiled, url, 0, NULL, 0) == 0)
        {
            result = regex_arr_ptr[i].policy_name;
            strncpy(content,regex_arr_ptr[i].pattern ,MAX_REGEX_LEN - 1);
            content[MAX_REGEX_LEN - 1] = '\0';
            break;
        }
    }
    pthread_rwlock_unlock(&g_regex_lock);
    return result;
}


