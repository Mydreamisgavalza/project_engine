#include "policy_worker.h"


/** 
* @brief 서버로부터 전달된 명령을 처리하는 함수이다.
*
* @details
* Django 관리 서버와의 소켓 통신을 통해 전달된 문자열 명령을 수신하고
* 명령의 내용에 따라 시스템 동작을 제어하며 다음과 같은 명령을 처리한다.
*
* - reload : 정책 파일을 다시 로드
* - recheck_errors : FastAPI 서버 상태를 재확인 
*
* @param fd 	Django 서버와 연결된 소켓 디스크립터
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
        policy_load_or_reload();    
    }
    // Django가 "recheck_errors\n" 보내면 fastapi체크
    else if(strncmp(buf, "recheck_errors", 14) == 0)
    {
        fastapi_recheck();
    }
}




// ---------------- Worker Thread ----------------
/**
* @brief 정책 제어 명령을 수신하는 서버 워커 스레드 함수
*
* @details
* Django 관리 서버로부터 전달되는 정책 제어 명령을 수신하기 위해
* TCP 서버 소켓을 생성하고 지정된 포트(SIGNAL_PORT)에서
* 클라이언트 연결을 대기한다.
* 
* handle_client() 함수를 호출하여 전달된 명령을 처리한다.
*
* 서버는 while 루프를 통해 지속적으로 연결을 수신하며
* 각 요청 처리가 끝나면 클라이언트 소켓을 종료한다.
*
* @param arg main 함수로부터 전달받는 인자(현재는 사용하지 않음)
*
* @return 실패 시 NULL
*/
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
