#include "common.h"
#include "structures.h"

int send_block_http_raw(const struct ip *ip_h, const struct tcphdr *tcp_h, const char *ifname, const char* url);