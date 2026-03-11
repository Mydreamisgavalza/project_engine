#include "app_log.h"

/** 
* @brief 로그 파일에 메세지를 기록하는 함수이다.
*
* @details
* 현재시간을 기준으로 시간을 기록하고,
* 로그레벨, 호출한 파일 이름, 메시지를 같이 기록한다.
* 로그의 결과를 logs/app.log 파일에 저장한다.
*
* @param file 로그를 호출한 파일이름
* @param level 차단 레벨 ex) info, error
* @param msg1 첫 번째 메세지
* @param msg2 두 번째 메세지

*/
void write_log_internal(const char *file,
                        const char *level,
                        const char *msg1,
                        const char *msg2)
{
    FILE *fp = fopen("logs/app.log", "a");
    if (fp == NULL) {
        perror("로그 파일 열기 실패");
        return;
    }

    time_t now = time(NULL);
    struct tm *t = localtime(&now);

    fprintf(fp, "[%04d-%02d-%02d %02d:%02d:%02d] [%s] [%s] %s %s\n",
            t->tm_year + 1900,
            t->tm_mon + 1,
            t->tm_mday,
            t->tm_hour,
            t->tm_min,
            t->tm_sec,
            level,
            file,      // 파일 이름 출력
            msg1,
            msg2);

    fclose(fp);
}
