#include "packet_worker.h"


#define WORD_SIZE 4

static void packet_handler(u_char *user,
                           const struct pcap_pkthdr *h,
                           const u_char *packet);


                           
// ---------------- Worker Thread ----------------
void *packet_worker(void *arg)
{
    
    // 에러버퍼 생성 ( pcap에러 관련 )
    char errbuf[PCAP_ERRBUF_SIZE];
    memset(errbuf, 0, sizeof(errbuf));

    // 인터페이스 생성 ( 외부로 나가는 인터페이스 )
    const char *dev = "eno1";

    // 필터링 용 구조체 생성
    struct bpf_program fp;

    // 패킷 핸들 생성
    pcap_t *handle = pcap_create(dev, errbuf);
	

    if (!handle)
    {
        write_log("ERROR", "pcap_create() failed :", errbuf);
        return NULL;
    }

    // 스냅샷 길이를 설정 ( 통상적으로 이더넷 최대 길이 65535 사용 )
	pcap_set_snaplen(handle, 65535);

    // 패킷 캡쳐의 범위를 설정 ( 같은 네트워크 대역 모두를 보기 위함 )
	pcap_set_promisc(handle, 1);

    // delaytime 설정
    pcap_set_timeout(handle, 1);

    // 패킷 핸들 활성화
    int ret = pcap_activate(handle);
	
    // BRF설정 패킷 캡처 필터
    if (pcap_compile(handle, &fp, "tcp port 80", 0, PCAP_NETMASK_UNKNOWN) != 0)
    {
        write_log("ERROR", "pcap_compile() failed :", pcap_geterr(handle));
		return NULL;
    }
    
    // 패킷의 필터링 규칙을 적용
   int r = pcap_setfilter(handle, &fp);
   

    // 패킷 캡쳐를 무한히 돌기 위한 세팅 ( 두번째 인자 0 -> 무한히 )
    pcap_loop(handle, 0, packet_handler, NULL);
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

    // Ethernet Header 부분
    const struct ether_header *ether_h = (struct ether_header *)packet;

    // 프로토콜의 타입이 IPv4가 맞는지 체크
    if (ntohs(ether_h->ether_type) != ETHERTYPE_IP)
    {
        return;
    }

    // 패킷의 길이를 검증 ( 잘못된 길이 방지 )
    if (pkthdr->caplen < ETHER_HDR_LEN + sizeof(struct ip))
    {
        return;
    }

    // IP Header 부분
    const struct ip *ip_h = (struct ip *)(packet + sizeof(struct ether_header));

    int ip_len = ip_h->ip_hl * WORD_SIZE;

    // TCP Header 부분
    struct tcphdr *tcp_h = (struct tcphdr *)((u_char *)ip_h + ip_len);

    int tcp_len = tcp_h->doff * WORD_SIZE;

    // 매개변수로 던질 페이로드 부분 + 페이로드 길이 
    const uint8_t *payload = (uint8_t *)tcp_h + tcp_len;
    int payload_len = pkthdr->caplen - sizeof(struct ether_header) - ip_len - tcp_len;

    // 잘못된 페이로드 길이 방지
    if (payload_len <= 0)
  	{
        return;
    }

    // 패킷의 정보를 담기위한 구조체 생성
    ParserPacket parsed_pkt;

    // http의 파싱 후 구조체 채우기
    if (http_parse_request(payload, payload_len, ip_h->ip_src.s_addr,
                           ntohs(tcp_h->th_dport), &parsed_pkt))
    {   
        // ip를 찍어보기 위한 변환 과정
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &parsed_pkt.src_ip, ip_str, sizeof(ip_str));

        // 테스트 용 구조체 찍기, 정보를 보기 위해 ( 삭제 예정 )
        printf("SRC_IP  : %s\n", ip_str);
        printf("DST_PORT: %u\n", parsed_pkt.dst_port);
        printf("METHOD  : %s\n", parsed_pkt.method);
        printf("DOMAIN  : %s\n", parsed_pkt.domain);
        printf("URL     : %s\n", parsed_pkt.url);
        printf("QUERY   : %s\n", parsed_pkt.query);

        // 정책 비교 작업 ( 정책 id 가 있을 경우 차단 페이지 반환 및 로그 작성, 없을 시 fastapi요청)
        const char *p_id = domain_policy_match(parsed_pkt.domain);

    
        if (!p_id)  
        {
            p_id = regex_policy_match(parsed_pkt.url);
        }
        
        // 정책 id가 있을 경우
        if (p_id)
        {  
            // 차단 페이지 반환 함수 호출
            send_block_http_raw(ip_h, tcp_h, "eno1", parsed_pkt.domain);


            // 사용 가능한 인덱스 추출 후 필요한 정보 담기 ( 로그 작성 부분 ) 및 요청
            int idx = queue_pop(&free_block_idx_q);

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
            // 사용 가능한 인덱스 추출 후 필요한 정보 담기 ( AI 요청 부분 ) 및 요청
            int ai_idx = queue_pop(&free_ai_idx_q);

            strncpy(req_arr[ai_idx].domain, parsed_pkt.domain, sizeof(req_arr[ai_idx].domain) - 1);
            req_arr[ai_idx].domain[sizeof(req_arr[ai_idx].domain) - 1] = '\0';

            strncpy(req_arr[ai_idx].request_url, parsed_pkt.url, sizeof(req_arr[ai_idx].request_url) - 1);
            req_arr[ai_idx].request_url[sizeof(req_arr[ai_idx].request_url) - 1] = '\0';

            queue_push(&ai_req_q, ai_idx);
        }
        
    }
}
