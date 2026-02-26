#include "fastapi_recheck.h"

void fastapi_recheck(void) 
{
    MYSQL* conn = connect_db();
    
    if (!conn)
    {
        return;
    }

    MYSQL_RES* res = select_db(conn, "select id,request_url, domain from ai_analysis_result where confidence_score = -1");

    if (!res)
    {
        close_db(conn);
        return;
    }
    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)))
    {
        if (!row[0] || !row[1] || !row[2])
        {
            continue;
        }

        char del_sql[256];

        snprintf(del_sql, sizeof(del_sql),
                 "DELETE FROM ai_analysis_result "
                 "WHERE id=%s AND confidence_score < 0",
                 row[0]);

        int deleted_count = delete_db(conn, del_sql);

        if (deleted_count != 1)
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
    close_db(conn);
}
