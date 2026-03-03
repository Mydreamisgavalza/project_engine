#include "block_handler.h"

#ifndef MAX_BLOCK_HTTP
#define MAX_BLOCK_HTTP 8192
#endif

static uint16_t checksum16(const void *data, size_t len)
{
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len > 1) { sum += *p++; len -= 2; }
    if (len == 1)   { sum += *(const uint8_t *)p; }

    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

static uint16_t tcp_checksum_strict(const struct ip *ip_h,
                                   const struct tcphdr *tcp_h,
                                   const uint8_t *payload, size_t payload_len)
{
    struct {
        uint32_t src;
        uint32_t dst;
        uint8_t  zero;
        uint8_t  proto;
        uint16_t tcp_len;
    } ph;

    ph.src = ip_h->ip_src.s_addr;  // network order 그대로 OK (바이트로 취급)
    ph.dst = ip_h->ip_dst.s_addr;
    ph.zero = 0;
    ph.proto = IPPROTO_TCP;
    ph.tcp_len = htons((uint16_t)(sizeof(struct tcphdr) + payload_len));

    // pseudo + tcp header + payload 를 연속 버퍼로 만들어 계산
    uint8_t buf[sizeof(ph) + sizeof(struct tcphdr) + MAX_BLOCK_HTTP + 2]; // payload 최대치에 맞춰 조절
    size_t off = 0;

    memcpy(buf + off, &ph, sizeof(ph));
    off += sizeof(ph);

    // tcp header는 check=0인 상태여야 함!
    memcpy(buf + off, tcp_h, sizeof(struct tcphdr));
    off += sizeof(struct tcphdr);

    memcpy(buf + off, payload, payload_len); off += payload_len;

    // payload 길이가 홀수면 0 패딩(체크섬 규칙)
    if (off & 1) buf[off++] = 0;

    return checksum16(buf, off);
}



static size_t calc_tcp_payload_len(const struct ip *ip_h, const struct tcphdr *tcp_h)
{
    size_t ip_hdr_len = (size_t)ip_h->ip_hl * 4;
    size_t tcp_hdr_len = (size_t)tcp_h->th_off * 4;
    size_t ip_total_len = (size_t)ntohs(ip_h->ip_len);

    if (ip_total_len < ip_hdr_len + tcp_hdr_len)
        return 0;

    return ip_total_len - ip_hdr_len - tcp_hdr_len;
}

static uint32_t calc_ack_advance(const struct tcphdr *tcp_h, size_t payload_len)
{
    // payload + (SYN?1:0) + (FIN?1:0)
    uint32_t adv = (uint32_t)payload_len;

    if (tcp_h->th_flags & TH_SYN)
        adv += 1;
    if (tcp_h->th_flags & TH_FIN)
        adv += 1;

    return adv;
}

static int send_rst_to_server_raw(const struct ip *ip_h,
                                  const struct tcphdr *tcp_h,
                                  const char *ifname)
{
    if (!ip_h || !tcp_h || !ifname) return -1;

    // 요청 payload 길이(SEQ 계산용)
    size_t req_payload_len = calc_tcp_payload_len(ip_h, tcp_h);
    uint32_t ack_adv = calc_ack_advance(tcp_h, req_payload_len);

    // RAW 소켓: TCP로 열기 (중요)
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (s < 0) { perror("socket(IPPROTO_TCP)"); return -1; }

    int on = 1;
    if (setsockopt(s, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0) {
        perror("setsockopt(IP_HDRINCL)");
        close(s); return -1;
    }

    if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   (socklen_t)strlen(ifname) + 1) < 0) {
        perror("setsockopt(SO_BINDTODEVICE)");
        close(s); return -1;
    }

    // TCP 헤더 (클라이언트 -> 서버 방향 그대로, RST|ACK)
    struct tcphdr th;
    memset(&th, 0, sizeof(th));
    th.th_sport = tcp_h->th_sport;   // 클라 포트
    th.th_dport = tcp_h->th_dport;   // 서버 80

    // ★ 핵심: "클라가 다음에 보낼 SEQ"로 맞추기
    // tcp_h->th_seq + (요청 payload + SYN/FIN 소비분)
    th.th_seq = htonl(ntohl(tcp_h->th_seq) + ack_adv);

    // ★ ACK는 "서버가 다음에 보낼 SEQ" = tcp_h->th_ack 그대로
    th.th_ack = tcp_h->th_ack;

    th.th_off = 5;
    th.th_flags = TH_RST | TH_ACK;
    th.th_win = htons(0);
    th.th_sum = 0;

    // IP 헤더 (클라 -> 서버 방향 그대로)
    struct ip iph;
    memset(&iph, 0, sizeof(iph));
    iph.ip_v = 4;
    iph.ip_hl = 5;
    iph.ip_tos = 0;
    iph.ip_id = htons((uint16_t)(rand() & 0xFFFF));
    iph.ip_off = htons(0);
    iph.ip_ttl = 64;
    iph.ip_p = IPPROTO_TCP;
    iph.ip_src = ip_h->ip_src;   // 클라 IP
    iph.ip_dst = ip_h->ip_dst;   // 서버 IP
    iph.ip_len = htons((uint16_t)(sizeof(struct ip) + sizeof(struct tcphdr)));

    iph.ip_sum = 0;
    iph.ip_sum = checksum16(&iph, sizeof(struct ip));

    // TCP checksum
    th.th_sum = 0;
    th.th_sum = tcp_checksum_strict(&iph, &th, NULL, 0);

    // 패킷 조립
    uint8_t pkt[sizeof(struct ip) + sizeof(struct tcphdr)];
    memcpy(pkt, &iph, sizeof(iph));
    memcpy(pkt + sizeof(iph), &th, sizeof(th));

    // 목적지 = 서버
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr = iph.ip_dst;

    char s_src[INET_ADDRSTRLEN], s_dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &iph.ip_src, s_src, sizeof(s_src));
    inet_ntop(AF_INET, &iph.ip_dst, s_dst, sizeof(s_dst));

  


    int rc = sendto(s, pkt, sizeof(pkt), 0, (struct sockaddr *)&sin, sizeof(sin));
    if (rc < 0) { perror("sendto(RST->server)"); close(s); return -1; }

    close(s);
    return 0;
}

static int send_rst_to_client_raw(const struct ip *ip_h,
                                  const struct tcphdr *tcp_h,
                                  const char *ifname)
{
    if (!ip_h || !tcp_h || !ifname) return -1;

    int s = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (s < 0) { perror("socket(IPPROTO_TCP)"); return -1; }

    int on = 1;
    if (setsockopt(s, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0) {
        perror("setsockopt(IP_HDRINCL)");
        close(s); return -1;
    }
    if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   (socklen_t)strlen(ifname) + 1) < 0) {
        perror("setsockopt(SO_BINDTODEVICE)");
        close(s); return -1;
    }

    // ★ 서버 -> 클라 방향으로 RST|ACK (서버 스푸핑)
    struct tcphdr th;
    memset(&th, 0, sizeof(th));
    th.th_sport = tcp_h->th_dport;   // 80
    th.th_dport = tcp_h->th_sport;   // 클라 ephemeral

    // 서버가 다음에 보낼 seq = tcp_h->th_ack (클라가 기대하는 서버 next seq)
    th.th_seq = tcp_h->th_ack;

    // 서버 ACK = 클라 seq + payload 소비분
    size_t req_payload_len = calc_tcp_payload_len(ip_h, tcp_h);
    uint32_t ack_adv = calc_ack_advance(tcp_h, req_payload_len);
    th.th_ack = htonl(ntohl(tcp_h->th_seq) + ack_adv);

    th.th_off = 5;
    th.th_flags = TH_RST | TH_ACK;
    th.th_win = htons(0);
    th.th_sum = 0;

    // IP: 서버 -> 클라 (서버 스푸핑)
    struct ip iph;
    memset(&iph, 0, sizeof(iph));
    iph.ip_v = 4;
    iph.ip_hl = 5;
    iph.ip_tos = 0;
    iph.ip_id = htons((uint16_t)(rand() & 0xFFFF));
    iph.ip_off = htons(0);
    iph.ip_ttl = 64;
    iph.ip_p = IPPROTO_TCP;

    iph.ip_src = ip_h->ip_dst;   // 서버 IP
    iph.ip_dst = ip_h->ip_src;   // 클라 IP

    iph.ip_len = htons((uint16_t)(sizeof(struct ip) + sizeof(struct tcphdr)));
    iph.ip_sum = 0;
    iph.ip_sum = checksum16(&iph, sizeof(struct ip));

    th.th_sum = 0;
    th.th_sum = tcp_checksum_strict(&iph, &th, NULL, 0);

    uint8_t pkt[sizeof(struct ip) + sizeof(struct tcphdr)];
    memcpy(pkt, &iph, sizeof(iph));
    memcpy(pkt + sizeof(iph), &th, sizeof(th));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr = iph.ip_dst;   // 목적지=클라

    int rc = sendto(s, pkt, sizeof(pkt), 0, (struct sockaddr *)&sin, sizeof(sin));
    if (rc < 0) { perror("sendto(RST->client)"); close(s); return -1; }

    close(s);
    return 0;
}

static int send_tcp_data_chunked(int s,
                                 const struct ip *base_iph,
                                 const struct tcphdr *base_th,
                                 const uint8_t *data, size_t data_len,
                                 struct sockaddr_in *dst,
                                 size_t chunk_size)
{
    uint8_t pkt[1600]; // MTU 근처로 작게 유지
    size_t sent = 0;
    uint32_t seq0 = ntohl(base_th->th_seq);

    while (sent < data_len) {
        size_t n = data_len - sent;
        if (n > chunk_size) n = chunk_size;

        struct ip iph = *base_iph;
        struct tcphdr th = *base_th;

        th.th_seq = htonl(seq0 + (uint32_t)sent);
        th.th_flags = TH_ACK | TH_PUSH;

        size_t total_len = sizeof(struct ip) + sizeof(struct tcphdr) + n;
        iph.ip_len = htons((uint16_t)total_len);
        iph.ip_sum = 0;
        iph.ip_sum = checksum16(&iph, sizeof(struct ip));

        th.th_sum = 0;
        th.th_sum = tcp_checksum_strict(&iph, &th, data + sent, n);

        memcpy(pkt, &iph, sizeof(iph));
        memcpy(pkt + sizeof(iph), &th, sizeof(th));
        memcpy(pkt + sizeof(iph) + sizeof(th), data + sent, n);

        if (sendto(s, pkt, total_len, 0, (struct sockaddr *)dst, sizeof(*dst)) < 0) {
            perror("sendto(chunk)");
            return -1;
        }
        sent += n;
    }
    return 0;
}

int send_block_http_raw(const struct ip *ip_h, const struct tcphdr *tcp_h, const char *ifname, const char* url)
{
    if (!ip_h || !tcp_h || !ifname)
        return -1;

    send_rst_to_server_raw(ip_h, tcp_h, ifname);
    // send_rst_to_client_raw(ip_h, tcp_h, ifname);
    
    // 0) 요청 payload 길이(ACK 계산용)
    size_t req_payload_len = calc_tcp_payload_len(ip_h, tcp_h);
    uint32_t ack_adv = calc_ack_advance(tcp_h, req_payload_len);

    // 1) RAW 소켓 생성
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (s < 0)
    {
        perror("socket(AF_INET,SOCK_RAW,IPPROTO_TCP)");
        return -1;
    }

    int on = 1;
    if (setsockopt(s, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0)
    {
        perror("setsockopt(IP_HDRINCL)");
        close(s);
        return -1;
    }

    // if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)strlen(ifname) + 1) < 0)
    // {
    //     perror("setsockopt(SO_BINDTODEVICE)");
    //     close(s);
    //     return -1;
    // }

    // 2) 차단 HTTP payload 만들기
    char body[MAX_BLOCK_HTTP];
    char block_http[MAX_BLOCK_HTTP];

    char timebuf[32];
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    snprintf(timebuf, sizeof(timebuf),
            "%04d-%02d-%02d %02d:%02d:%02d",
            tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
            tmv.tm_hour, tmv.tm_min, tmv.tm_sec);

    // url NULL 방지
    const char *safe_url = (url && url[0]) ? url : "-";

    int body_len = snprintf(body, sizeof(body),
    "<!doctype html>"
    "<html lang=\"ko\">"
    "<head>"
    "  <meta charset=\"utf-8\" />"
    "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />"
    "  <meta name=\"robots\" content=\"noindex,nofollow\" />"
    "  <title>접속이 제한되었습니다</title>"
    "  <style>"
    "    :root{"
    "      --bg:#0b1220;"
    "      --panel: rgba(255,255,255,.06);"
    "      --text: rgba(255,255,255,.92);"
    "      --muted: rgba(255,255,255,.68);"
    "      --line: rgba(255,255,255,.14);"
    "      --danger:#ff4d6d;"
    "      --warn:#ffb020;"
    "      --shadow: 0 18px 60px rgba(0,0,0,.45);"
    "      --radius: 18px;"
    "      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, \"Liberation Mono\", \"Courier New\", monospace;"
    "      --sans: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, \"Noto Sans KR\", \"Apple SD Gothic Neo\", Arial, \"Malgun Gothic\", sans-serif;"
    "    }"
    "    *{box-sizing:border-box}"
    "    body{"
    "      margin:0;font-family:var(--sans);color:var(--text);"
    "      min-height:100svh;display:grid;place-items:center;padding:24px;"
    "      background:"
    "        radial-gradient(1200px 800px at 20%% 10%%, rgba(255,77,109,.25), transparent 55%%),"
    "        radial-gradient(900px 600px at 80%% 20%%, rgba(77,225,193,.18), transparent 55%%),"
    "        radial-gradient(1000px 700px at 60%% 90%%, rgba(255,176,32,.14), transparent 55%%),"
    "        linear-gradient(180deg, #070b14, var(--bg));"
    "    }"
    "    .card{width:min(860px, 100%%);background: linear-gradient(180deg, var(--panel), rgba(255,255,255,.03));"
    "      border:1px solid var(--line);border-radius: var(--radius);box-shadow: var(--shadow);overflow:hidden;}"
    "    .header{padding:18px 20px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:14px;"
    "      background: linear-gradient(90deg, rgba(255,77,109,.12), rgba(255,255,255,.02));}"
    "    .header .pill{margin-left:auto;}"
    "    .badge{width:44px;height:44px;border-radius:14px;display:grid;place-items:center;background: rgba(255,77,109,.18);"
    "      border:1px solid rgba(255,77,109,.35);flex:0 0 auto;}"
    "    .badge svg{width:22px;height:22px}"
    "    .title h1{margin:0;font-size:20px;letter-spacing:-.2px}"
    "    .body{padding:18px 20px 20px;}"
    "    .alert{display:flex;gap:12px;padding:14px;border-radius:14px;border:1px solid rgba(255,176,32,.35);"
    "      background: rgba(255,176,32,.10);margin-bottom:14px;}"
    "    .dot{width:10px;height:10px;border-radius:999px;background: var(--warn);margin-top:6px;"
    "      box-shadow: 0 0 0 6px rgba(255,176,32,.18);flex:0 0 auto;}"
    "    .alert h2{margin:0;font-size:15px}"
    "    .alert p{margin:6px 0 0;color:var(--muted);font-size:13px;line-height:1.5}"
    "    .grid{display:grid;grid-template-columns: 1fr 1fr;gap:10px;margin-top:10px;}"
    "    .kv{padding:12px;border-radius:14px;border:1px solid var(--line);background: rgba(255,255,255,.04);}"
    "    .k{font-size:12px;color:var(--muted);margin-bottom:6px}"
    "    .v{font-size:13px;font-family: var(--mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}"
    "    .footer{margin-top:14px;padding-top:14px;border-top:1px solid var(--line);color: rgba(255,255,255,.55);"
    "      font-size:12px;display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;}"
    "    .pill{display:inline-flex;align-items:center;gap:8px;padding:8px 10px;border-radius:999px;"
    "      border:1px solid var(--line);background: rgba(255,255,255,.03);font-size:12px;color: rgba(255,255,255,.75);"
    "      font-family: var(--mono);}"
    "    .pill .s{width:8px;height:8px;border-radius:999px;background: var(--danger);box-shadow: 0 0 0 5px rgba(255,77,109,.14);}"
    "    @media (max-width: 720px){.grid{grid-template-columns:1fr}}"
    "  </style>"
    "</head>"
    "<body>"
    "  <section class=\"card\" aria-label=\"차단 안내\">"
    "    <div class=\"header\">"
    "      <div class=\"badge\" aria-hidden=\"true\">"
    "        <svg viewBox=\"0 0 24 24\" fill=\"none\">"
    "          <path d=\"M12 2l8 4v6c0 5-3.5 9.5-8 10-4.5-.5-8-5-8-10V6l8-4z\" stroke=\"rgba(255,255,255,.9)\" stroke-width=\"1.8\"/>"
    "          <path d=\"M8.5 12.2l2.3 2.4 4.8-5\" stroke=\"rgba(255,255,255,.9)\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>"
    "        </svg>"
    "      </div>"
    "      <div class=\"title\">"
    "        <h1>접속이 제한되었습니다</h1>"
    "      </div>"
    "      <div class=\"pill\"><span class=\"s\" aria-hidden=\"true\"></span><span>BLOCKED</span></div>"
    "    </div>"
    "    <div class=\"body\">"
    "      <div class=\"alert\" role=\"alert\">"
    "        <div class=\"dot\" aria-hidden=\"true\"></div>"
    "        <div>"
    "          <h2>차단 사유: 불법/유해 사이트</h2>"
    "          <p>해당 사이트는 불법/유해 사이트로 판단되어 차단되었습니다.</p>"
    "        </div>"
    "      </div>"
    "      <div class=\"grid\" aria-label=\"요청 정보\">"
    "        <div class=\"kv\"><div class=\"k\">요청 사이트</div><div class=\"v\">%s</div></div>"
    "        <div class=\"kv\"><div class=\"k\">차단 시각</div><div class=\"v\">%s</div></div>"
    "      </div>"
    "      <div class=\"footer\">"
    "        <div>문의: <span>vision@mail.com</span> · vision 차단 정책실</div>"
    "      </div>"
    "    </div>"
    "  </section>"
    "</body>"
    "</html>",
    safe_url, timebuf);

    int block_http_len = snprintf(block_http, sizeof(block_http),
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Content-Length: %d\r\n"
    "Connection: close\r\n"
    "\r\n"
    "%s",
    body_len, body);




    // 3) TCP 헤더 (응답: src/dst swap)
    struct tcphdr th;
    memset(&th, 0, sizeof(th));

    th.th_sport = tcp_h->th_dport;
    th.th_dport = tcp_h->th_sport;

    // 서버 SEQ = 클라이언트가 기대하는 다음 서버 시퀀스(요청 ACK 그대로)
    th.th_seq = tcp_h->th_ack;

    // 서버 ACK = 클라이언트 SEQ + payload + (SYN/FIN 소비분)
    th.th_ack = htonl(ntohl(tcp_h->th_seq) + ack_adv);

    th.th_off = 5;
    th.th_flags = TH_ACK | TH_PUSH;

    // 윈도우는 복사해도 되지만, 안정적으로 고정값도 OK
    // th.th_win = tcp_h->th_win;
    th.th_win = htons(65535);

    th.th_sum = 0;

    // 4) IP 헤더 (응답: src/dst swap)
    struct ip iph;
    memset(&iph, 0, sizeof(iph));

    iph.ip_v = 4;
    iph.ip_hl = 5;
    iph.ip_tos = 0;

    // ip_id/ip_off는 네트워크 오더로 넣는 게 안전
    iph.ip_id = htons((uint16_t)(rand() & 0xFFFF));
    iph.ip_off = htons(0);

    iph.ip_ttl = 64;
    iph.ip_p = IPPROTO_TCP;

    iph.ip_src = ip_h->ip_dst;
    iph.ip_dst = ip_h->ip_src;

    uint8_t pkt[10000];
    size_t total_len = sizeof(struct ip) + sizeof(struct tcphdr) + (size_t)block_http_len;
    if (total_len > sizeof(pkt))
    {
        fprintf(stderr, "packet too large\n");
        close(s);
        return -1;
    }

    iph.ip_len = htons((uint16_t)total_len);

    iph.ip_sum = 0;
    iph.ip_sum = checksum16(&iph, sizeof(struct ip));

    // 5) TCP checksum
    th.th_sum = 0;
  

    // 6) 패킷 조립
   

    // 7) sendto 목적지: 클라이언트 IP
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr = ip_h->ip_src;

    if (send_tcp_data_chunked(s, &iph, &th,
                          (const uint8_t *)block_http, (size_t)block_http_len,
                          &sin, 1400) < 0) {
        close(s);
        return -1;
    }
    struct tcphdr fin_th = th;
    fin_th.th_flags = TH_ACK | TH_FIN;

    // seq = 기존 seq + 데이터 길이
    uint32_t seq_host = ntohl(th.th_seq);
    fin_th.th_seq = htonl(seq_host + (uint32_t)block_http_len);

    fin_th.th_sum = 0;

    // IP 길이 (payload 없음)
    struct ip fin_iph = iph;
    fin_iph.ip_len = htons(sizeof(struct ip) + sizeof(struct tcphdr));
    fin_iph.ip_sum = 0;
    fin_iph.ip_sum = checksum16(&fin_iph, sizeof(struct ip));

    fin_th.th_sum = tcp_checksum_strict(&fin_iph, &fin_th, NULL, 0);

    uint8_t fin_pkt[sizeof(struct ip) + sizeof(struct tcphdr)];
    memcpy(fin_pkt, &fin_iph, sizeof(struct ip));
    memcpy(fin_pkt + sizeof(struct ip), &fin_th, sizeof(struct tcphdr));

    sendto(s, fin_pkt,
        sizeof(struct ip) + sizeof(struct tcphdr),
        0, (struct sockaddr *)&sin, sizeof(sin));
        close(s);
    return 0;
}