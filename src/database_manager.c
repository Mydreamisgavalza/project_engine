#include "common.h"
#include "database_manager.h"

/** 
* @brief 데이터베이스 연결하는 함수
* @return 성공시 conn(연결 핸들), 생성 실패시 NULL
*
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
* @brief 데이터베이스 연결해제하는 함수
* @param conn(연결 핸들)
*
*/
void close_db(MYSQL* conn)
{
    mysql_close(conn);
}


/** 
* @brief 데이터베이스에 추가하는 함수
* @param conn 데이터베이스에 연결된 핸들
* @param sql 데이터베이스에 실행할 쿼리문
* @return int 성공시 SUCCESS, 실패시 FAIL
*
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
* @brief 데이터베이스의 데이터 조회하는 함수
* @param conn 데이터베이스에 연결된 핸들
* @param sql 데이터베이스에 실행할 쿼리문
* @return 성공 시 결과, 실패시 NULL
*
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
* @brief 데이터테이스 테이블의 데이터 삭제용 함수
* @param conn 데이터베이스에 연결된 핸들
* @param sql 데이터베이스에 실행할 쿼리문
* @return 성공 시 결과, 실패시 NULL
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
