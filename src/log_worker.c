#include "log_worker.h"

/** 
* @brief stmt생성용 함수
* @return 성공시 stmt, 생성 실패시 NULL
*
*/
static MYSQL_STMT* prepare_stmt(MYSQL* conn, const char* sql)
{
    MYSQL_STMT* stmt = mysql_stmt_init(conn);
    if (!stmt)
    {
        // TODO : log파일로 수정예정
		write_log("ERROR", "mysql_stmt_init() failed", "");
        return NULL;
    }

    if (mysql_stmt_prepare(stmt, sql, (unsigned long)strlen(sql)) != 0)
    {
        // TODO : log 파일로 수정예정
        write_log("ERROR", "mysql_stmt_prepare() failed", "");
		mysql_stmt_close(stmt);
        return NULL;
    }

    return stmt;
    
}


/** 
* @brief intergrated_detection_logs테이블에 데이터 추가 함수 
* @param stmt 생성된 stmt
* @param log 데이터를 넣을 해당 구조체
* @return 성공시 1, 생성 실패시 0
*
*/
static int insert_integrated(MYSQL_STMT* stmt, DetectionLog* log)
{
    MYSQL_BIND bind[7];
    memset(bind, 0, sizeof(bind));

    char ip_str[INET_ADDRSTRLEN];

    struct in_addr addr;
    addr.s_addr = log->client_ip;

    if (!inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)))
    {
        return 0;
    }

    unsigned long len_ip          = strlen(ip_str);
    unsigned long len_request_url = strlen(log->request_url);
    unsigned long len_domain      = strlen(log->domain);
    unsigned long len_policy_id   = strlen(log->policy_id);
    unsigned long len_method      = strlen(log->http_method);
    unsigned long len_query       = strlen(log->query_string);
    
  
    bind[0].buffer_type   = MYSQL_TYPE_STRING;
    bind[0].buffer        = ip_str;
    bind[0].buffer_length = sizeof(ip_str);
    bind[0].length        = &len_ip;

  
    bind[1].buffer_type   = MYSQL_TYPE_STRING;
    bind[1].buffer        = log->request_url;
    bind[1].buffer_length = sizeof(log->request_url);
    bind[1].length        = &len_request_url;


    bind[2].buffer_type   = MYSQL_TYPE_STRING;
    bind[2].buffer        = log->domain;
    bind[2].buffer_length = sizeof(log->domain);
    bind[2].length        = &len_domain;

    
    bind[3].buffer_type   = MYSQL_TYPE_STRING;
    bind[3].buffer        = log->policy_id;
    bind[3].buffer_length = sizeof(log->policy_id);
    bind[3].length        = &len_policy_id;

 
    bind[4].buffer_type   = MYSQL_TYPE_STRING;
    bind[4].buffer        = log->http_method;
    bind[4].buffer_length = sizeof(log->http_method);
    bind[4].length        = &len_method;

 
    bind[5].buffer_type = MYSQL_TYPE_LONG;
    bind[5].buffer      = &log->dst_port;
    bind[5].is_unsigned = 1;

   
    bind[6].buffer_type   = MYSQL_TYPE_STRING;
    bind[6].buffer        = log->query_string;
    bind[6].buffer_length = sizeof(log->query_string);
    bind[6].length        = &len_query;

    if (mysql_stmt_reset(stmt) != 0)
    {
		write_log("ERROR", "mysql_stmt_reset() failed", "");
        return 0;
    }  

    if (mysql_stmt_bind_param(stmt, bind) != 0)
    {
        write_log("ERROR", "mysql_stmt_bind_param() failed", "");
		return 0;
    }  

    if (mysql_stmt_execute(stmt) != 0)
    {
        write_log("ERROR", "mysql_stmt_execute() failed", "");
        return 0;
    }  

    return 1;

}

/** 
* @brief ai_analysis_result 테이블에 데이터 추가 함수 
* @param stmt 생성된 stmt
* @param log 데이터를 넣을 해당 구조체
* @return 성공시 1, 생성 실패시 0
*
*/
static int insert_ai(MYSQL_STMT* stmt, const FastApiReq* req, const FastApiRes* res)
{
    MYSQL_BIND bind[3];
    memset(bind, 0, sizeof(bind));

    unsigned long len_url    = (unsigned long)strlen(req->request_url);
    unsigned long len_domain = (unsigned long)strlen(req->domain);
    
   
    double score = (res->api_status == 1) ? (double)res->confidence_score : -1.0;
    

    bind[0].buffer_type   = MYSQL_TYPE_STRING;
    bind[0].buffer        = (void*)req->request_url;
    bind[0].buffer_length = len_url;
    bind[0].length        = &len_url;

    bind[1].buffer_type   = MYSQL_TYPE_STRING;
    bind[1].buffer        = (void*)req->domain;
    bind[1].buffer_length = len_domain;
    bind[1].length        = &len_domain;

    bind[2].buffer_type = MYSQL_TYPE_DOUBLE;
    bind[2].buffer      = &score;
    bind[2].is_null       = 0;
    bind[2].length        = 0;


    if (mysql_stmt_reset(stmt) != 0)   
    {
		write_log("ERROR", "mysql_stmt_reset() failed", "");
        return 0;
    }         
    if (mysql_stmt_bind_param(stmt, bind) != 0) 
    {
		write_log("ERROR", "mysql_stmt_bind_param() failed", "");
        return 0;
    }
    if (mysql_stmt_execute(stmt) != 0)  
    {
		write_log("ERROR", "mysql_stmt_execute() failed", "");
        return 0;
    }        

    return 1; 
}




// ---------------- Worker Thread ----------------
void* log_worker(void* arg)
{
    // intergrated_detection_logs테이블 추가에 필요한 쿼리문
    const char* sql_integrated = 
        "insert into integrated_detection_logs "
        "(client_ip, request_url, domain, policy_id, http_method, dst_port, query_string) "
        "values (?, ?, ?, ?, ?, ?, ?)";

    // ai_analysis_result테이블 추가에 필요한 쿼리문
    const char* sql_ai =
        "INSERT INTO ai_analysis_result "
        "(request_url, domain, confidence_score) "
        "VALUES (?, ?, ?) "
        "ON DUPLICATE KEY UPDATE "
        "hit_count = hit_count + 1, "
        "last_seen = CURRENT_TIMESTAMP, "
        "confidence_score = VALUES(confidence_score)";

    MYSQL* conn = connect_db();

    // 오토커밋 실행
    mysql_autocommit(conn, 1);

    MYSQL_STMT* stmt_integrated = prepare_stmt(conn, sql_integrated);

    if (!stmt_integrated)
    {
    	write_log("ERROR", "prepare_stmt() failed", ""); 
	    return NULL;
    }

    MYSQL_STMT* stmt_ai = prepare_stmt(conn, sql_ai);

    if (!stmt_ai)
    {
		write_log("ERROR", "prepare_stmt() failed", "");
        mysql_stmt_close(stmt_integrated);
        return NULL;
    }

    while(1) 
    {
        int packed = queue_pop(&log_work_q);

        // 패킹되있는 버전 언패킹 과정
        int type = UNPACK_TYPE(packed);
        int idx = UNPACK_IDX(packed);

        printf("type=%d idx=%d\n", type, idx);

        if (type == LOG_BLOCK)
        {
            if(!insert_integrated(stmt_integrated, &block_arr[idx]))
            {
                // TODO : log파일로 변경
                //printf("bind failed\n");
				write_log("ERROR", "insert_integrated() failed", "");
            }

            queue_push(&free_block_idx_q, idx);
        }
        else if(type == LOG_AI)
        {
            if(!insert_ai(stmt_ai, &req_arr[idx], &res_arr[idx]))
            {
                // TODO : log파일로 변경
				//printf("bind failed\n");
				write_log("ERROR", "insert_ai() failed", "");
            }
            queue_push(&free_ai_idx_q, idx);
        }
        else
        {
            // TODO : 다른타입예외처리
            continue;
        }
    }
    
    if (stmt_integrated)
    {
        mysql_stmt_close(stmt_integrated);
        stmt_integrated = NULL;
    }
    if (stmt_ai)
    {
        mysql_stmt_close(stmt_ai);
        stmt_ai = NULL;
    }
	if (conn) 
	{
		close_db(conn);
		conn = NULL;
	}
}
