#pragma once
#include "common.h"

#ifndef MAX_METHOD_LEN
#define MAX_METHOD_LEN 8
#endif

#ifndef MAX_DOMAIN_LEN
#define MAX_DOMAIN_LEN 256
#endif

#ifndef MAX_URL_LEN
#define MAX_URL_LEN 2048
#endif

#ifndef MAX_QUERY_LEN
#define MAX_QUERY_LEN 1024
#endif


typedef struct {
    uint32_t src_ip;
    uint16_t dst_port;
    char method[MAX_METHOD_LEN];
    char domain[MAX_DOMAIN_LEN];
    char url[MAX_URL_LEN];
    char query[MAX_QUERY_LEN];
} ParserPacket;


int http_parse_request(const uint8_t* payload, size_t len, uint32_t src_ip, uint16_t dst_port, ParserPacket* parsed_pkt);
