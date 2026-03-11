#include "fastapi_recheck.h"

/** 
* @brief FastAPI 처리 실패 요청을 재처리하는 함수이다.
*
* @details
* AI 분석 결과에서 confidence_score가 -1인 요청을 조회하여
* 다시 ai_req_q에 전달한다.
*
*/
void fastapi_recheck(void) 
{
    MYSQL* conn_sel 다= connect_db();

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
