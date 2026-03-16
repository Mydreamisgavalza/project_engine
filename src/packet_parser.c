#include "packet_parser.h"


/** 
* @brief HTTP 요청 패킷인지 확인하는 함수
*
* @details
* TCP payload의 시작 부분이 HTTP 메서드로
* 시작하는지 확인하여 HTTP 요청 여부를 판단한다.
*
* @param payload_ptr 	패킷의 페이로드 시작 포인터
* @param len 			페이로드의 길이
*
* @return HTTP 요청이면 SUCCESS, 아니면 FAIL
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

        // 길이가 일치하고 같으면 성공
        if (len >= mlen && memcmp(payload_ptr, methods[i], mlen) == 0)
        {
			return SUCCESS;
        }
    }

    return FAIL;

}



/** 
* @brief HTTP 요청 패킷을 파싱하는 함수
*
* TCP payload 데이터를 분석하여 HTTP 요청 정보(method, domain, url ,query)를
* ParserPacket 구조체에 저장한다.
*
* 먼저 payload가 HTTP 요청인지 확인한 뒤, 요청 라인에서 메서드와 URI를 추출하고
* LOST 헤더를 찾아 도메인값을 구한다. 이후 URI에 쿼리스트링이 포함되어 있이면
* 분히하여 저장하고, 최종적으로 전체 URL을 만들어 구조체에 저장한다.
*
* 파싱 도중 HTTP 형식이 아니거나 필요한 값이 없으면 FAIL을 반환한다.
*
* @param payload 	HTTP 요청 payload 포인터
* @param len 		payaload 길이
* @param src_ip 	요청을 보낸 클라이언트 IP
* @param dst_port 	목적지 포트 번호 
* @param parsed_pkt 파싱 내용 담을 구조체
* @return 			파싱 성공시 SUCCESS, 실패 시 FAIL
*/
int http_parse_request(const uint8_t* payload, size_t len,
                        uint32_t src_ip, uint16_t dst_port, ParserPacket* parsed_pkt)
{   
    // 비어있는 값이 오거나 잘못된 길이면 0 반환
    if (!payload || !parsed_pkt || len < 16)
    {
        return FAIL;
    }

    // 구조체 초기화 후 매개변수로 받아온 src_ip와 dst_port 세팅
    memset(parsed_pkt, 0, sizeof(ParserPacket));
    parsed_pkt->src_ip = src_ip;
    parsed_pkt->dst_port = dst_port;

    // http 메서드가 아닐경우 0 반환
    if (!is_http_request(payload, len))
    {
        return FAIL;
    }
    
    // 문자열 함수를 쓰기위한 복사 변수 생성
    char data_buf[8192];

    size_t copy_len = len;
    if (copy_len > sizeof(data_buf) - 1)
        copy_len = sizeof(data_buf) - 1;

    memcpy(data_buf, payload, copy_len);
    data_buf[copy_len] = '\0';

    const char* data = data_buf;

    
    // 요청의 라인끝 부분 찾기 없으면 0반환
    const char* line_end = strstr(data, "\r\n");
    if (!line_end)
    {
        return FAIL;
    }

    // 요청 메서드 공백제거 ( 메서드는 끝에 공백이 무조건 있음 )
    const char* method_end = strchr(data, ' ');
    if (!method_end)
    {
        return FAIL;
    }

    // 메서드 길이 구하기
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
        return FAIL;
    }

    char uri[MAX_URL_LEN];
    size_t uri_size = sizeof(uri);
    memset(uri, 0, uri_size);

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

    // host 헤더 찾기
    const char* host = strstr(data, "\r\nHost:");

    if (!host)
    {
        host = strstr(data, "\r\nhost:");
    }

    if (!host)
    {
        return FAIL;
    }

    // :까지이동후 주소연산으로 다음으로 이동
    host = strchr(host,':');

    if (!host)
    {
        return FAIL;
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
        return FAIL;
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

    // url 추가 ( 쿼리스트링 있을 경우와 없을 경우 )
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

    return SUCCESS;
}
