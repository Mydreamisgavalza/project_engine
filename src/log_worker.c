#include "log_worker.h"


/** 
* @brief stmt생성용 함수
* @return 성공시 stmt, 생성 실패시 NULL
*
*/
static MYSQL_STMT* prepare_stmt(MYSQL* conn, const char* sql)
{
    // stmt 초기화
    MYSQL_STMT* stmt = mysql_stmt_init(conn);

    if (!stmt)
    {
		write_log("ERROR", "mysql_stmt_init() failed", "");
        return NULL;
    }

    // stmt 준비 단계
    if (mysql_stmt_prepare(stmt, sql, (unsigned long)strlen(sql)) != 0)
    {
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
    MYSQL_BIND bind[9];
    memset(bind, 0, sizeof(bind));

    char ip_str[INET_ADDRSTRLEN];

    struct in_addr addr;
    addr.s_addr = log->client_ip;

    if (!inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)))
    {
        return 0;
    }

    unsigned long ip_len          = strlen(ip_str);
    unsigned long request_url_len = strlen(log->request_url);
    unsigned long domain_len      = strlen(log->domain);
    unsigned long policy_name_len = strlen(log->policy_name);
    unsigned long policy_type_len = strlen(log->policy_type);
    unsigned long content_len     = strlen(log->content);
    unsigned long method_len      = strlen(log->http_method);
    unsigned long query_len       = strlen(log->query_string);
    
    
    bind[0].buffer_type   = MYSQL_TYPE_STRING;
    bind[0].buffer        = ip_str;
    bind[0].buffer_length = ip_len;
    bind[0].length        = &ip_len;

  
    bind[1].buffer_type   = MYSQL_TYPE_STRING;
    bind[1].buffer        = log->request_url;
    bind[1].buffer_length = request_url_len;
    bind[1].length        = &request_url_len;


    bind[2].buffer_type   = MYSQL_TYPE_STRING;
    bind[2].buffer        = log->domain;
    bind[2].buffer_length = domain_len;
    bind[2].length        = &domain_len;

    bind[3].buffer_type   = MYSQL_TYPE_STRING;
    bind[3].buffer        = log->content;
    bind[3].buffer_length = content_len;
    bind[3].length        = &content_len;

    
    bind[4].buffer_type   = MYSQL_TYPE_STRING;
    bind[4].buffer        = log->policy_name;
    bind[4].buffer_length = policy_name_len;
    bind[4].length        = &policy_name_len;

    bind[5].buffer_type   = MYSQL_TYPE_STRING;
    bind[5].buffer        = log->policy_type;
    bind[5].buffer_length = policy_type_len;
    bind[5].length        = &policy_type_len;

 
    bind[6].buffer_type   = MYSQL_TYPE_STRING;
    bind[6].buffer        = log->http_method;
    bind[6].buffer_length = method_len;
    bind[6].length        = &method_len;

 
    bind[7].buffer_type = MYSQL_TYPE_LONG;
    bind[7].buffer      = &log->dst_port;
    bind[7].is_unsigned = 1;

   
    bind[8].buffer_type   = MYSQL_TYPE_STRING;
    bind[8].buffer        = log->query_string;
    bind[8].buffer_length = query_len;
    bind[8].length        = &query_len;

    if (mysql_stmt_reset(stmt) != 0)
    {
		write_log("ERROR", "integrated mysql_stmt_reset() failed", "");
        return 0;
    }  

    if (mysql_stmt_bind_param(stmt, bind) != 0)
    {
        write_log("ERROR", "integrated mysql_stmt_bind_param() failed", "");
		return 0;
    }  

    if (mysql_stmt_execute(stmt) != 0)
    {
        write_log("ERROR", "integrated mysql_stmt_execute() failed", "");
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

    unsigned long url_len    = (unsigned long)strlen(req->request_url);
    unsigned long domain_len = (unsigned long)strlen(req->domain);
    
   
    double score =(double)res->confidence_score;
    

    bind[0].buffer_type   = MYSQL_TYPE_STRING;
    bind[0].buffer        = (void*)req->request_url;
    bind[0].buffer_length = url_len;
    bind[0].length        = &url_len;

    bind[1].buffer_type   = MYSQL_TYPE_STRING;
    bind[1].buffer        = (void*)req->domain;
    bind[1].buffer_length = domain_len;
    bind[1].length        = &domain_len;

    bind[2].buffer_type   = MYSQL_TYPE_DOUBLE;
    bind[2].buffer        = &score;
    bind[2].is_null       = 0;
    bind[2].length        = 0;


    if (mysql_stmt_reset(stmt) != 0)   
    {
		write_log("ERROR", "ai mysql_stmt_reset() failed", "");
        return 0;
    }         
    if (mysql_stmt_bind_param(stmt, bind) != 0) 
    {
		write_log("ERROR", "ai mysql_stmt_bind_param() failed", "");
        return 0;
    }
    if (mysql_stmt_execute(stmt) != 0)  
    {
		write_log("ERROR", "ai mysql_stmt_execute() failed", "");
        return 0;
    }        

    return 1; 
}




// ---------------- Worker Thread ----------------
void* log_worker(void* arg)
{
    // intergrated_detection_logs 테이블 추가에 필요한 쿼리문
    const char* integrated_sql = 
        "insert into integrated_detection_logs "
        "(client_ip, request_url, domain, content, policy_name, policy_type, http_method, dst_port, query_string) "
        "values (?, ?, ?, ?, ?, ?, ?, ?, ?)";

    // ai_analysis_result 테이블 추가에 필요한 쿼리문
    const char* ai_sql =
        "insert into ai_analysis_result "
        "(request_url, domain, confidence_score) "
        "values (?, ?, ?) "
        "on duplicate key update "
        "hit_count = hit_count + 1, "
        "last_seen = current_timestamp, "
        "confidence_score = IF(confidence_score = -1, VALUES(confidence_score), confidence_score)";

    MYSQL* conn = connect_db();

    MYSQL_STMT* integrated_stmt = prepare_stmt(conn, integrated_sql);

    if (!integrated_stmt)
    {
    	write_log("ERROR", "integrated prepare_stmt() failed", ""); 
	    return NULL;
    }

    MYSQL_STMT* ai_stmt = prepare_stmt(conn, ai_sql);

    if (!ai_stmt)
    {
		write_log("ERROR", "ai prepare_stmt() failed", "");
        mysql_stmt_close(integrated_stmt);
        return NULL;
    }

    while(1) 
    {
        int packed = queue_pop(&log_work_q);
        
        // 패킹되있는 버전 언패킹 과정
        int type = UNPACK_TYPE(packed);
        int idx = UNPACK_IDX(packed);
        
        
        if (type == LOG_BLOCK)
        {
            g_block_log_count++;
            if(!insert_integrated(integrated_stmt, &block_arr[idx]))
            {
                write_log("ERROR", "insert_integrated() failed", "");
            }
            
            queue_push(&free_block_idx_q, idx);
        }
        else if(type == LOG_AI)
        {
            g_ai_log_count++;
            if(!insert_ai(ai_stmt, &req_arr[idx], &res_arr[idx]))
            {
                write_log("ERROR", "insert_ai() failed", "");
            }
            queue_push(&free_ai_idx_q, idx);
        }
        else
        {
            // TODO : 다른타입예외처리
            continue;
        }
        
        //print_stats();
    }
    

    
    if (integrated_stmt)
    {
        mysql_stmt_close(integrated_stmt);
        integrated_stmt = NULL;
    }
    if (ai_stmt)
    {
        mysql_stmt_close(ai_stmt);
        ai_stmt = NULL;
    }
	if (conn) 
	{
		close_db(conn);
		conn = NULL;
	}
}
