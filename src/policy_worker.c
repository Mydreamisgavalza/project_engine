#include "policy_worker.h"


/** 
* @brief 파일 내부에서 TCP 페이로드를 잘라서 보내기 위한 함수
* @param fd 연결된 파일 디스크립터
*
*/
static void handle_client(int fd)
{
    char buf[256];

    int n = (int)recv(fd, buf, sizeof(buf) - 1, 0);

    if (n <= 0) 
    {
        return;
    }

    buf[n] = '\0';

    // Django가 "reload\n" 보내면 리로드
    if (strncmp(buf, "reload", 6) == 0)
    {
        printf("[ENGINE] Got signal: %s", buf);
        policy_load_or_reload();    
    }
    // Django가 "recheck_errors\n" 보내면 fastapi체크
    else if(strncmp(buf, "recheck_errors", 14) == 0)
    {
        printf("[ENGINE] Got signal: %s", buf);
        fastapi_recheck();
    }
}




// ---------------- Worker Thread ----------------
void* policy_worker(void* arg)
{

    // 서버 소켓 생성
    int server_socket = socket(AF_INET, SOCK_STREAM, 0);

    int opt = 1;
    setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;

    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    addr.sin_port = htons(SIGNAL_PORT);

    if (bind(server_socket, (struct sockaddr*)&addr, sizeof(addr)) < 0) 
    {
		write_log("ERROR", "bind() failed", "");
		close(server_socket);
        return NULL;
    }

    if (listen(server_socket, 16) < 0) 
    {
        write_log("ERROR", "listen() failed", "");
		close(server_socket);
        return NULL;
    }

    while (1)
    {
        
        int client_socket = accept(server_socket, NULL, NULL);

        if (client_socket < 0) continue;

        handle_client(client_socket);

        close(client_socket);
    }

    return NULL;
}
