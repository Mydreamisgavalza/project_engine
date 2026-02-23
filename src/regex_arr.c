#include "regex_arr.h"
#include "globals.h"
/** 
* @brief 매개변수로 들어온 url패턴이 정규표현식에 부합한지 찾는 함수
* @param url 패킷캡쳐된 url주소
* @return 일치하면 해당하는 포인터(policy_id) 없으면 NULL
*
*/
const char* regex_policy_match(const char* url)
{
    regex_t regex;

    for (int i = 0; i < regex_arr_count; i++)
    {
        if (regexec(&regex_arr_ptr[i].compiled, url, 0, NULL, 0) == 0)
        {
            return regex_arr_ptr[i].policy_id;
        }
    }
    return NULL;
}


/** 
* @brief 
*
*/
void regex_free_all(void)
{
    if (!regex_arr_ptr)
    {
        return;
    }

    for (int  i = 0; i < regex_arr_count; i++)
    {
        regfree(&regex_arr_ptr[i].compiled);
    }
    free(regex_arr_ptr);
    regex_arr_ptr = NULL;
    regex_arr_count = 0;
}