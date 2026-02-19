#include "common.h"
#include "database_manager.h"
#include "globals.h"
#include "index_queue.h"
#include "domain_hash.h"


int main()
{
	MYSQL* conn = connect_db();
	close_db(conn);

	return 0;
}
