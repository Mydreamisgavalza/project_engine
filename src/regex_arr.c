#include "regex_arr.h"

/** 
* @brief URL이 정규표현식 정책에 일치하는지 검사하는 함수이다.
*
* @param url 	검사할 URL 주소
* @return 		일치하는 정책이 있을 경우 해당하는 policy_name, 없을 경우 NULL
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


