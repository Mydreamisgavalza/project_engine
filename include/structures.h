#pragma once
#include "common.h"

/**
* @struct DomainPolicy
* @brief 도메인 정책을 저장하는 해시 테이블  구조체
*
* @details
* 도메인 주소와 해당 도메인에 적용할 정책 이름을 저장한다.
* 해시 값을 이용해 비교 연산을 최소화하여 도메인 검색 성능을
* 향상시키기 위해 사용된다. 여러 정책 노드는 p_next 포인터를 
* 통해 연결 리스트 형태로 관리된다.
*/
typedef struct DomainPolicy{
    // 유해 도메인 정책
    char domain[MAX_DOMAIN_LEN]; /**< 적용될 도메인 정책 */
    
	char policy_name[MAX_POLICY_NAME_LEN]; /**< 도메인 정책 아이디 */
    
	uint64_t hash_cache; /**< 도메인 문자열 비교를 줄이기 위해 미리 계산해 저장한 해시 값 */
    
	struct DomainPolicy* p_next; /**< 다음 노드를 가리키는 연결 리스트 포인터 */
} DomainPolicy;



/**
* @struct RegexPolicy
* @brief 정규식을 이용한 정책정보를 저장하는 구조체
*
* @details
* 특정 패턴에 해당하는 도메인을 검사하기 위해
* 정규식 기반 정책 정보를 저장한다.
* 미리 컴파일된 정규식이 저장되어 빠른 패턴 매칭을 수행할 수 있다.
*/
typedef struct RegexPolicy {
    char pattern[MAX_REGEX_LEN];			/**< 검사할 정규식 패턴 문자열 */
    char policy_name[MAX_POLICY_NAME_LEN];	/**< 해당 패턴이 일치할 경우 적용할 정책 이름 */
    regex_t compiled;						/**< regcomp()로 미리 컴파일된 정규식 개체 */
} RegexPolicy;



/**
* @struct DetectionLog
* @brief 탐지된 요청 정보를 기록하기 위한 로그 구조체
*
* @details
* 패킷 검사 과정에서 탐지된 유해 요청 정보를 기록하기 위해 사용된다.
*/
typedef struct DetectionLog {
    
	uint32_t client_ip;						/**< 요청을 보낸 클라이언트의 IP 주소 */

    uint32_t dst_port;						/**< 요청이 전달된 목적지 포트 번호 */
    
    char policy_name[MAX_POLICY_NAME_LEN];	/**< 적용된 차단 정책 아이디 */
    
    char policy_type[MAX_POLICY_TYPE_LEN];	/**< 적용된 정책 유형 */
    
    char content[MAX_REGEX_LEN];			/**< 탐지에 사용된 정책 값 */
    
    char http_method[MAX_METHOD_LEN];		/**< HTTP 요청 메서드 (GET, POST 등) */
    
    char domain[MAX_DOMAIN_LEN];			/**< 차단된 요청의 대상 도메인 주소 */
    
    char request_url[MAX_URL_LEN];			/**< 클라이언트가 요청한 전체 URL */
    
    char query_string[MAX_QUERY_LEN];		/**< 요청 URL에 포함된 Query String */
} DetectionLog;



/**
* @struct IndexQueue
* @brief 인덱스 관리를 위한 원형 큐 구조체
*
* 작업에 사용할 인덱스를 저장하고 관리하기 위한 원형 큐이다.
* 여러 스레드 환경에서 안전하게 접근할 수 있도록 mutex와
* condition variable을 사용하여 작업를 수행한다.
* 큐의 상태는 count 값을 통해 비어있음과 가득참을 구분한다.
*/
typedef struct {
    // 큐의 크기
    int data[QUEUE_SIZE]; 		/**< 큐에 저장되는 인덱스 값 배열 */
    
	int head;					/**< 원형 큐의 head 위치 (데이터를 꺼내는 위치) */
    
	int tail;					/**< 원형 큐의 tail 위치 (데이터를 추가하는 위치) */
    
	int count;					/**< 현재 큐에 저장된 데이터 개수
                    				(0 = 비어있음, QUEUE_SIZE = 가득참) */

    // mutex lock 키
    pthread_mutex_t lock;		/**< 큐 접근 동기화를 위한 mutex lock */
    
	pthread_cond_t not_empty;	/**< 큐가 비어있지 않을 때 대기 스레드를 깨우는 condition 변수 */
    
	pthread_cond_t not_full;	/**< 큐가 가득 차지 않았을 때 대기 스레드를 깨우는 condition 변수 */


} IndexQueue;



/**
* @struct FastApiReq
* @brief FastAPI 서버로 전달되는 요쳥 데이터를 저장하는 구조체
*
* @details
* 차단 여부 분석을 위해 외부 AI/FastAPI 서버로 전송할
* 요청 데이터를 저장한다. 요청 도메인과 클라이언트가
* 접근하려는 URL 정보를 포함한다.*
*/
typedef struct {
    char domain[MAX_DOMAIN_LEN];	/**< 분석 대상 도메인 주소 */
    char request_url[MAX_URL_LEN];	/**< 클라이언트가 요청한 전체 URL */
} FastApiReq;



/**
* @struct FastApiRes
* @brief FastAPI 분석 결과를 저장하는 응답 구조체
*
* @details
* AI 분석 서버(FastAPI)에서 반환된 결과 데이터를 저장한다.
*/
typedef struct FastApiRes {
    float confidence_score;   /**< AI 모델이 판단한 위험 확률 */
} FastApiRes;

/**
* @struct ParserPacket
* @brief 패킷 파싱 결과를 저장하는 구조체
*
* @details
* 패킷 분석 과정에서 HTTP 요청에서 필요한 정보를 파싱하여
* 저장하기 위한 구조체이다. 클라이언트 IP, 목적지 포트,
* 요청 메서드, 도메인, URL, Query String 등의 정보를 포함한다.
*/
typedef struct {
    uint32_t src_ip;				/**< 요청을 보낸 클라이언트의 IP 주소 */
    uint16_t dst_port;				/**< 요청이 전달된 목적지 포트 번호 */
    char method[MAX_METHOD_LEN];	/**< HTTP 요청 메서드 (GET, POST 등) */
    char domain[MAX_DOMAIN_LEN];		/**< 요청 대상 도메인 주소 */    
	char url[MAX_URL_LEN];			/**< 요청한 URL 경로 */
    char query[MAX_QUERY_LEN];		/**< 요청 URL에 포함된 Query String */
} ParserPacket;
