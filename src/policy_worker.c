#include "policy_worker.h"

void print_hash_table_test(DomainPolicy** table, size_t bucket_count)
{
    for (size_t i = 0; i < bucket_count; i++)
    {
        DomainPolicy* node = table[i];
        if (node)
        {
            printf("Bucket %zu:\n", i);
            while (node)
            {
                printf("  Domain: %s, Policy: %s, Hash: %llu\n",
                       node->domain, node->policy_id, node->hash_cache);
                node = node->p_next;
            }
        }
    }
}
#define SIGNAL_PORT 5555

static void handle_client(int fd)
{
    char buf[256];
    int n = (int)recv(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) return;
    buf[n] = '\0';

    // Django가 "reload\n" 보내면 리로드
    if (strncmp(buf, "reload", 6) == 0)
    {
        printf("[ENGINE] Got signal: %s", buf);
        policy_load_or_reload();    
    }
    // Django가 "recheck_errors\n" 보내면 fastpai체크
    else if(strncmp(buf, "recheck_errors", 14) == 0)
    {
        printf("[ENGINE] Got signal: %s", buf);
        fastapi_recheck();
    }
}




// ---------------- Worker Thread ----------------
void* policy_worker(void* arg)
{

    int server_socket = socket(AF_INET, SOCK_STREAM, 0);

    int opt = 1;
    setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;

    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    addr.sin_port = htons(SIGNAL_PORT);

    if (bind(server_socket, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
		write_log("ERROR", "bind() failed", "");
		close(server_socket);
        return NULL;
    }

    if (listen(server_socket, 16) < 0) {
        write_log("ERROR", "listen() failed", "");
		close(server_socket);
        return NULL;
    }

    while (1)
    {
        
        int client_socket = accept(server_socket, NULL, NULL);

        if (client_socket < 0) continue;

        
        handle_client(client_socket);
        
        print_hash_table_test(domain_hash_ptr, domain_bucket_count);

        close(client_socket);
    }

    return NULL;
}
