#include "packet_worker.h"


#define WORD_SIZE 4

static void packet_handler(u_char *user,
                           const struct pcap_pkthdr *h,
                           const u_char *packet);


void *packet_worker(void *arg)
{
    
    char errbuf[PCAP_ERRBUF_SIZE];
    memset(errbuf, 0, sizeof(errbuf));

    const char *dev = "eno1";
    struct bpf_program fp;

    // 패킷 핸들 생성
    pcap_t *handle = pcap_create(dev, errbuf);
	



    if (!handle)
    {
        // TODO : 추후 로그로 수정
        fprintf(stderr, "pcap_create() failed : %s\n", errbuf);
        return NULL;
    }

	pcap_set_snaplen(handle, 65535);
	pcap_set_promisc(handle, 1);
    // delaytime 조정
    pcap_set_timeout(handle, 1);

    // 패킷 핸들 활성화
    int ret = pcap_activate(handle);
	
    // BRF설정 패킷 캡처 필터
    if (pcap_compile(handle, &fp, "tcp port 80", 0, PCAP_NETMASK_UNKNOWN) != 0)
    {
        fprintf(stderr, "pcap_compile() failed : %s\n", pcap_geterr(handle));
        return NULL;
    }
    
   int r = pcap_setfilter(handle, &fp);
   


    pcap_loop(handle, -1, packet_handler, NULL);
    if (handle)
    {
        pcap_close(handle);   
        handle = NULL;
    }
}

/**
 * @brief 패킷 처리 함수 pcap_loop의 콜백함수
 * @param user 콜백함수에 전달할 매개 변수
 * @param pkthdr 캡처된 패킷에 대한 정보 구조체
 * @param packet 캡처된 패킷
 *
 */
static void packet_handler(u_char *user,
                           const struct pcap_pkthdr *pkthdr,
                           const u_char *packet)
{
    int idx = -1;
    // Ethernet Header부분
    const struct ether_header *ether_h = (struct ether_header *)packet;

    if (ntohs(ether_h->ether_type) != ETHERTYPE_IP)
    {
		printf("type in\n");
        return;
    }

    if (pkthdr->caplen < ETHER_HDR_LEN + sizeof(struct ip))
    {
		printf("len in\n");
        return;
    }

    // IP Header 부분
    const struct ip *ip_h = (struct ip *)(packet + sizeof(struct ether_header));

    int ip_len = ip_h->ip_hl * WORD_SIZE;

    // TCP Header 부분
    struct tcphdr *tcp_h = (struct tcphdr *)((u_char *)ip_h + ip_len);

    int tcp_len = tcp_h->doff * WORD_SIZE;

    // 매개변수로 던질 페이로드 부분
    const uint8_t *payload = (uint8_t *)tcp_h + tcp_len;
    int payload_len = pkthdr->caplen - sizeof(struct ether_header) - ip_len - tcp_len;

    if (payload_len <= 0)
  	{
        return;
    }

    ParserPacket parsed_pkt;

    if (http_parse_request(payload, payload_len, ip_h->ip_src.s_addr,
                           ntohs(tcp_h->th_dport), &parsed_pkt))
    {
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &parsed_pkt.src_ip, ip_str, sizeof(ip_str));

        printf("SRC_IP  : %s\n", ip_str);
        printf("DST_PORT: %u\n", parsed_pkt.dst_port);
        printf("METHOD  : %s\n", parsed_pkt.method);
        printf("DOMAIN  : %s\n", parsed_pkt.domain);
        printf("URL     : %s\n", parsed_pkt.url);
        printf("QUERY   : %s\n", parsed_pkt.query);

        const char *p_id = domain_policy_match(parsed_pkt.domain);

        if (!p_id)
        {
            p_id = domain_policy_match(parsed_pkt.url);
        }
        if (!p_id)  
        {
            p_id = regex_policy_match(parsed_pkt.url);
        }
        // 필요한 테이터 추가
        if (p_id)
        {  
             if (ntohs(tcp_h->th_dport) != 80) return;

            
            if (payload_len < 4) return;
            if (!(memcmp(payload, "GET ", 4) == 0 ||
                memcmp(payload, "POST", 4) == 0 ||
                memcmp(payload, "HEAD", 4) == 0)) return;


            send_block_http_raw(ip_h, tcp_h, "eno1", parsed_pkt.domain);

            idx = queue_pop(&free_block_idx_q);

            block_arr[idx].client_ip = parsed_pkt.src_ip;

            block_arr[idx].dst_port = parsed_pkt.dst_port;
            
            strncpy(block_arr[idx].policy_id, p_id, sizeof(block_arr[idx].policy_id) - 1);
            block_arr[idx].policy_id[sizeof(block_arr[idx].policy_id) - 1] = '\0';

            strncpy(block_arr[idx].http_method, parsed_pkt.method, sizeof(block_arr[idx].http_method) - 1);
            block_arr[idx].http_method[sizeof(block_arr[idx].http_method) - 1] = '\0';

            strncpy(block_arr[idx].domain, parsed_pkt.domain, sizeof(block_arr[idx].domain) - 1);
            block_arr[idx].domain[sizeof(block_arr[idx].domain) - 1] = '\0';

            strncpy(block_arr[idx].request_url, parsed_pkt.url, sizeof(block_arr[idx].request_url) - 1);
            block_arr[idx].request_url[sizeof(block_arr[idx].request_url) - 1] = '\0';

            strncpy(block_arr[idx].query_string,  parsed_pkt.query, sizeof(block_arr[idx].query_string) - 1);
            block_arr[idx].query_string[sizeof(block_arr[idx].query_string) - 1] = '\0';

            queue_push(&log_work_q, PACK_LOG(LOG_BLOCK, idx));
        }
        else 
        {
            int ai_idx = queue_pop(&free_ai_idx_q);

            strncpy(req_arr[ai_idx].domain, parsed_pkt.domain, sizeof(req_arr[ai_idx].domain) - 1);
            req_arr[ai_idx].domain[sizeof(req_arr[ai_idx].domain) - 1] = '\0';

            strncpy(req_arr[ai_idx].request_url, parsed_pkt.url, sizeof(req_arr[ai_idx].request_url) - 1);
            req_arr[ai_idx].request_url[sizeof(req_arr[ai_idx].request_url) - 1] = '\0';

            queue_push(&ai_req_q, ai_idx);
        }
        
    }
}
