#include "common.h"
#include "packet_parser.h"



/** 
* @brief http 메서드인지 찾기 위한 내부 함수
* @param payload_ptr 패킷의 페이로드 시작 주소값
* @param len 페이로드의 길이
* @return 맞으면 1, 아니면 0
*
*/
static int is_http_request(const uint8_t* payload_ptr, size_t len)
{
    // http method의 배열
    const char* methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ",
        "DELETE ", "OPTIONS ", "PATCH "
    };

    // 위의 배열의 길이 : 반복문 돌기위함
    int arr_len = (int)(sizeof(methods)/sizeof(methods[0]));

    for (int i = 0; i < arr_len; i++)
    {   
        // 배열의 i번째 인덱스의 길이
        size_t mlen = strlen(methods[i]);
        // 길이가 일치하고 같으면 return 1
        if (len >= mlen && memcmp(payload_ptr, methods[i], mlen) == 0)
        {
            write_log("ERROR", "The lengths are same", "");
			return 1;
        }
    }

    return 0;

}





/** 
* @brief 요청패킷이 http이면 파싱해서 구조체에 값을 채워주는 함수
* @param payload 페이로드 부분의 주소값
* @param len 페이로드의 길이
* @param src_ip 보내는 사람 ip
* @param dst_port 도착하는 곳의 포트번호 
* @return 파싱에 성공(끝나면) 1반환, 그외의 예외시 0을 반환
*
*/
int http_parse_request(const uint8_t* payload, size_t len,
                        uint32_t src_ip, uint16_t dst_port, ParserPacket* parsed_pkt)
{   
    // 비어있는 값이 오거나 잘못된 길이면 0반환
    if (!payload || !parsed_pkt || len < 16)
    {
        return 0;
    }

    // 구조체 초기화후 매개변수로 받아온 src_ip와 dst_port 세팅
    memset(parsed_pkt, 0, sizeof(ParserPacket));
    parsed_pkt->src_ip = src_ip;
    parsed_pkt->dst_port = dst_port;

    // http메서드가 아닐경우 0반환
    if (!is_http_request(payload, len))
    {
		write_log("ERROR", "not http", "");
        return 0;
    }
    
    // 문자열 함수를 쓰기위한 복사 변수 생성
    const char* data = (const char*)payload;
    
    // 요청의 라인끝 부분 찾기 없으면 0반환
    const char* line_end = strstr(data, "\r\n");
    if (!line_end)
    {
		write_log("ERROR", "not found line_end", "");
        return 0;
    }

    // 요청 메서드 공백제거 (메서드는 끝에 공백이 무조건 있음)
    const char* method_end = strchr(data, ' ');
    if (!method_end)
    {
		write_log("ERROR", "method_end is null", "");
        return 0;
    }
    size_t mlen = (size_t)(method_end - data);
    if (mlen >= MAX_METHOD_LEN)    
    {
        mlen = MAX_METHOD_LEN - 1;
    }

    memcpy(parsed_pkt->method, data, mlen);
    parsed_pkt->method[mlen] = '\0';
    // uri 뽑기 메서드의 공백뒷부분 ex) GET "index/html"에서 "index/html" 이부분 
    const char* uri_end = strchr(method_end + 1, ' ');
    if (!uri_end)
    {
		write_log("ERROR", "uri_end is null", "");
        return 0;
    }

    char uri[MAX_URL_LEN];
    size_t uri_size = sizeof(uri);
    memset(uri, 0,uri_size);

    size_t uri_len = (size_t)(uri_end - (method_end + 1));
    
    if (uri_len >= uri_size)
    {
        uri_len = uri_size - 1;
    }
    memcpy(uri, method_end + 1, uri_len);
    uri[uri_len] = '\0';

    
    // 쿼리스트링 분리하고 구조체에 값 넣는 작업
    // strchr은 뒤에 문자가있으면 그문자의 주소값 반환
    char* query = strchr(uri, '?');
    // 쿼리스트링이 있을 경우 첫 ?는 떼고 추가하는 작업
    if (query)
    {   
        *query = '\0';
        strncpy(parsed_pkt->query, query + 1, MAX_QUERY_LEN - 1);
        parsed_pkt->query[MAX_QUERY_LEN - 1] = '\0';
    }
    else
    {
        parsed_pkt->query[0] = '\0';
    }
    // 구조체에 url값 추가
    // ===== 전체 URL 조립 =====
    

    // host 헤더 찾기
    const char* host = strstr(data, "\r\nHost:");
    if (!host)
    {
        host = strstr(data, "\r\nhost:");
    }
    if (!host)
    {
        return 0;
    }
    // :까지이동후 주소연산으로 다음으로 이동
    host = strchr(host,':');
    if (!host)
    {
		write_log("INFO", "host is null 2", "");
        return 0;
    }
    host++;

    // 공백, 개행 제거
    while (*host == ' ' || *host == '\t')
    {
        host++;
    }

    // host끝부분 찾기
    const char* host_end = strstr(host, "\r\n");
    if(!host_end)
    {
		write_log("INFO", "host_end is null", "");
        return 0;
    }
    // 도메인 처리 작업
    size_t host_len = (size_t)(host_end - host);
    if (host_len >= MAX_DOMAIN_LEN)
    {
        host_len = MAX_DOMAIN_LEN - 1;
    }
    memcpy(parsed_pkt->domain, host, host_len);
    parsed_pkt->domain[host_len] = '\0';

    // ex) :8080 포트번호 제거
    char* colon = strchr(parsed_pkt->domain, ':');
    if (colon)
    {
        *colon = '\0';
    }

    if (parsed_pkt->query[0] != '\0')
    {
        snprintf(parsed_pkt->url,
                MAX_URL_LEN,
                "http://%s%s?%s",
                parsed_pkt->domain,
                uri,
                parsed_pkt->query);
    }
    else
    {
        snprintf(parsed_pkt->url,
                MAX_URL_LEN,
                "http://%s%s",
                parsed_pkt->domain,
                uri);
    }

    return 1;


}
