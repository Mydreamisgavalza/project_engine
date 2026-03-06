#pragma once

/* 1. 기본 라이브러리 */
#include <stdio.h>          // printf ...
#include <string.h>         // strlen ...
#include <stdlib.h>         // malloc ...
#include <stdbool.h>        // true ...
#include <unistd.h>         // close ...
#include <stdint.h>         // uint64_t ...
#include <signal.h>
#include <stdatomic.h>
#include <time.h>
#include <errno.h>

/* 2. 패킷 캡처 관련 */ 
#include <pcap.h>      
#include <arpa/inet.h>         
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/ether.h>

/* 3. 소켓 통신 관련 */
#include <sys/socket.h>

/* 4. 멀티 스레드 관련 */
#include <pthread.h>

/* 5. 데이터 베이스 관련 */
#include <mysql/mysql.h>
#include <regex.h>

/* 6. logs/app_log 파일 작성 관련 */
#include <time.h>
#include "app_log.h"

#include "engine_define.h"
#include "structures.h"
