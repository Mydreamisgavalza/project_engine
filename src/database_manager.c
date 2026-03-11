#include "common.h"
#include "database_manager.h"

/** 
* @brief MYSQL 데이터베이스에 연결하는 함수이다.
*
* @datails MYSQL 핸들러를 생성한 뒤,
* 지정된 DB 서버 정보로 접속을 시도한다.
*
* 핸들러 생성 또는 DB 접속에 실패하면 로그를 남기고 NULL을 반환한다.
*
* 연걸에 성공하면 autocommit을 켠 뒤 핸들러를 반환한다.
*
* @return 성공 시 MYSQL 핸들러, 생성 실패 시 NULL 반환
*/
MYSQL* connect_db(void)
{
    MYSQL* conn = mysql_init(NULL);

    if (!conn)
    {
		write_log("ERROR", "mysql_init() failed", "");
        return NULL;
    }
	else
	{
		write_log("INFO", "mysql_init() create", "");
	}

    if (!mysql_real_connect(
        conn
        , "192.168.100.25"
        , "ktech"
        , "ktech!@#$"
        , "SecurityAdmin"
        , 3306
        , NULL
        , 0
    ))
    {
        write_log("ERROR", "mysql_init() failed :", mysql_error(conn));
        close_db(conn);
        return NULL;
    }
	else
	{
        write_log("INFO", "mysql_init() create ", "");
	}
    mysql_autocommit(conn, 1);
    return conn;
}



/** 
* @brief 데이터베이스 연결을 종료하는 함수이다.
*
* @details
* 전달받은 핸들러를 이용해 데이터베이스 연결을 종료한다.
*
* @param conn	 	MYSQL 핸들러
*/
void close_db(MYSQL* conn)
{
    mysql_close(conn);
}


/** 
* @brief INSERT 쿼리를 실행하는 함수이다.
*
* @details 
* 전달 받은 sql 문자열을 이용해 데이터베이스에 INSERT 쿼리를 실행한다.
* 
* 쿼리 실행 중 오류가 발생하면 에러 로그를 기록하고 FAIL을 반환한다.
*
* @param conn 		MYSQL 핸들러
* @param sql 		데이터베이스에 실행할 쿼리문
*
* @return 성공 시 	SUCCESS, 실패 시 FAIL 반환
*/
int insert_db(MYSQL* conn, const char* sql)
{
    if (mysql_query(conn, sql))
    {  
		write_log("ERROR", "insert_db() failed :", mysql_error(conn));
        return FAIL;
    }
    return SUCCESS;
}


/** 
* @brief 데이터베이스의 데이터를 조회하는 함수이다.
*
* @details 
* 전달받은 SQL SELECT 쿼리를 실행한 뒤,
* 조회 결과를 MYSQL_RES 형태로 반환한다.
* 
* 쿼리 실행 또는 결과 저장 과정에서 오류가 발생하면
* 에러 로그를 기록하고 NULL을 반환한다.
*
* @param conn 		MYSQL 핸들러
* @param sql 		데이터베이스에 실행할 쿼리문
*
* @return 			성공 시 조회 결과, 실패 시 NULL 반환
*/
MYSQL_RES* select_db(MYSQL* conn, const char* sql)
{
    if (mysql_query(conn, sql))
    {  
		write_log("ERROR", "select_db failed :", mysql_error(conn));
        return NULL;
    }

    MYSQL_RES* result = mysql_store_result(conn);

    if (!result)
    {   
        write_log("ERROR", "mysql_store_result() failed :", mysql_error(conn));
		return NULL;
    }
    return result;
}


/** 
* @brief 데이터베이스 테이블의 데이터를 삭제하는 함수이다.
*
* @details
* 전달받은 DELETE 쿼리를 실행하여
* 데이터베이스에서 해당 데이터를 삭제한다.

* 쿼리 실행 중 오류가 발생하면 에러 로그를 기록하고 -1을 반환한다.
*
* 삭제가 정상적으로 수행되면 영향을 받은 행의 개수를 반환한다.
*
* @param conn 		MYSQL 핸들러
* @param sql 		데이터베이스에 실행할 쿼리문
* @return 			성공 시 결과, 실패 시 NULL 반환
*
*/
int delete_db(MYSQL* conn, const char* sql)
{
    if (mysql_query(conn, sql))
    {
        printf("delete failed : %s\n", mysql_error(conn));
        write_log("ERROR", "delete_db() failed :", mysql_error(conn));
		return -1;
    }
    
    my_ulonglong affected = mysql_affected_rows(conn);

    return (int)affected;

}
