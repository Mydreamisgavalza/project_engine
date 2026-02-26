// db 최초연결용
MYSQL* connect_db(void);

// db close용
void close_db(MYSQL*);

// insert 실행용
int insert_db(MYSQL*, const char*);

// select 실행용
MYSQL_RES* select_db(MYSQL*, const char*);

// delete 실행용
int delete_db(MYSQL* conn, const char* sql);