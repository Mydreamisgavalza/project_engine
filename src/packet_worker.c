#include "packet_worker.h"
#include "packet_parser.h"
#include "domain_hash.h"
#include "block_handler.h"
#include "regex_arr.h"

#define WORD_SIZE 4

static void packet_handler(u_char *user,
                           const struct pcap_pkthdr *h,
                           const u_char *packet);

void *packet_worker(void *arg)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    memset(errbuf, 0, sizeof(errbuf));

    const char *dev = "enp0s3";
    struct bpf_program fp;

    // 패킷 핸들 생성
    pcap_t *handle = pcap_create(dev, errbuf);

    if (!handle)
    {
        // TODO : 추후 로그로 수정
        fprintf(stderr, "pcap_create() failed : %s\n", errbuf);
        return NULL;
    }

    // delaytime 조정
    pcap_set_timeout(handle, 10);

    // 패킷 핸들 활성화
    if (pcap_activate(handle) != 0)
    {
        // TODO : 추후 로그로 수정
        printf("pcap_activate() failed : %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }

    // BRF설정 패킷 캡처 필터
    if (pcap_compile(handle, &fp, "tcp dst port 8080", 0, PCAP_NETMASK_UNKNOWN) != 0)
    {
        fprintf(stderr, "pcap_compile() failed : %s\n", pcap_geterr(handle));
        return NULL;
    }
    pcap_setfilter(handle, &fp);

    pcap_loop(handle, -1, packet_handler, NULL);

    pcap_close(handle);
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

    // Ethernet Header부분
    const struct ether_header *ether_h = (struct ether_header *)packet;

    if (ntohs(ether_h->ether_type) != ETHERTYPE_IP)
    {
        return;
    }

    if (pkthdr->caplen < ETHER_HDR_LEN + sizeof(struct ip))
    {
        return;
    }

    // IP Header 부분
    const struct ip *ip_h = (struct ip *)(packet + ETHER_HDR_LEN);

    int ip_len = ip_h->ip_hl * WORD_SIZE;

    // TCP Header 부분
    struct tcphdr *tcp_h = (struct tcphdr *)((u_char *)ip_h + ip_len);

    int tcp_len = tcp_h->th_off * WORD_SIZE;

    // 매개변수로 던질 페이로드 부분
    const uint8_t *payload = (uint8_t *)tcp_h + tcp_len;
    int payload_len = ntohs(ip_h->ip_len) - ip_len - tcp_len;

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
        printf("%s\n", p_id);
        if (p_id)
        {
            send_block_http_raw(ip_h, tcp_h, "enp0s3");
        }

        p_id = regex_policy_match(parsed_pkt.url);

        if (p_id)
        {
            send_block_http_raw(ip_h, tcp_h, "enp0s3");
        }
    }
}