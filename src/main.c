#include "common.h"
#include "database_manager.h"


int main()
{
	MYSQL* conn = connect_db();
	close_db(conn);

	return 0;
}
