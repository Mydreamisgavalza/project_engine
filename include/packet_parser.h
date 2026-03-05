#pragma once
#include "common.h"




int http_parse_request(const uint8_t* payload, size_t len, uint32_t src_ip, uint16_t dst_port, ParserPacket* parsed_pkt);
