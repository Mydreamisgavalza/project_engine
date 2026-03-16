#include "log_worker.h"

/**
* @brief SQL 실행을 위해 stmt를 생성하는 함수
*
* @details
* MYSQL 연결을 이용해 stmt를 초기화하고 전달받은 SQL 쿼리를 준비한다. 
*
* stmt 생성 또는 준비 단계에서 오류가 발생하면 로그를 기록하고 NULL을 반환한다.
*
* @param conn MYSQL 핸들러
* @param sql 쿼리 문자열
*
* @return 성공시 stmt 포인터, 실패시 NULL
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
* @brief DetectionLog 데이터를 DB에 저장하는 함수
*
* @details
* 전달받은 DetectionLog 구조체의 데이터를 stmt에 바인딩하여 실행한다. 
* 
* 클라이언트 IP는 문자열로 변환하여 저장하며,
* 각 필드는 MYSQL_BIND 구조체를 이용해 stmt에 연결된다.
*
* @param stmt 실행할 stmt
* @param log db에 저장할 DetectionLog 구조체 포인터
* 
* @return 성공 시 SUCCESS, 실패 시 FAIL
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
        return FAIL;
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
        return FAIL;
    }  

    if (mysql_stmt_bind_param(stmt, bind) != 0)
    {
        write_log("ERROR", "integrated mysql_stmt_bind_param() failed", "");
		return FAIL;
    }  

    if (mysql_stmt_execute(stmt) != 0)
    {
        write_log("ERROR", "integrated mysql_stmt_execute() failed", mysql_stmt_error(stmt));
        return FAIL;
    }  

    return SUCCESS;

}



/** 
* @brief AI 분석 결과를 DB에 저장하는 함수
*
* @details
* FastAPI 요청 정보와 분석 결과를 stmt에 바인딩하여
* 실행한다. 
*
* stamt 초기화, 파라미터 바인딩,  실행 과정에서 오류가
* 발생하면 로그를 기록하고 0을 반환한다.
*
* @param stmt 실행할 stmt
* @param req FastAPI 요청 정보 구조체
* @param res FastAPI 분석 결과 구조체 
*
* @return 성공시 1, 생성 실패시 0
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
/**
* @brief 로그 작업을 DB에 저장하는 워커 스레드 함수
*
* @details 로그 작업 큐(log_work_q)에서 작업 정보를 가져와
* 작업 종류에 따라 차단 로그 또는 AI 분석 결과를
* 데이터베이스에 저장하는 함수이다.
*
* @param arg main 함수로 부터 전달받은 매개변수(현재는 NULL)
*/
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
