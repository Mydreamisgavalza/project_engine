#include "fastapi_recheck.h"

/** 
* @brief fastapi오류로 인해 요청 들어온 것을 처리 하는 함수
*
*/
void fastapi_recheck(void) 
{
    MYSQL* conn_sel = connect_db();

    if (!conn_sel)
    {
        return;
    }

    MYSQL_RES* res = select_db(conn_sel, "select id,request_url, domain from ai_analysis_result where confidence_score = -1");

    if (!res)
    {
        write_log("INFO", "select falied: ", "RECHECK");
        close_db(conn_sel);
        return;
    }

    MYSQL_ROW row;
    
    while ((row = mysql_fetch_row(res)))
    {
        if (!row[0] || !row[1] || !row[2])
        {
            continue;
        }


        int ai_idx = queue_pop(&free_ai_idx_q);

        strncpy(req_arr[ai_idx].request_url, row[1], sizeof(req_arr[ai_idx].request_url) - 1);
        req_arr[ai_idx].request_url[sizeof(req_arr[ai_idx].request_url) - 1] = '\0';

        strncpy(req_arr[ai_idx].domain, row[2], sizeof(req_arr[ai_idx].domain) - 1);
        req_arr[ai_idx].domain[sizeof(req_arr[ai_idx].domain) - 1] = '\0';

    
        queue_push(&ai_req_q, ai_idx);

    }

    mysql_free_result(res);
    close_db(conn_sel);
  
}
