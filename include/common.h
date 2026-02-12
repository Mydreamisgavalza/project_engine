#pragma once

/* 1. 기본 라이브러리 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>

/* 2. 패킷 캡처 관련 */
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>


/* 3. 소켓 통신 관련 */
#include <sys/socket.h>


/* 4. 멀티 스레드 관련 */
#include <pthread.h>


/* 5. 시간 및 시스템 관련 */
#include <time.h>
#include <signal.h>


