#include "app_log.h"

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
