#pragma once
#include "common.h"
#include "globals.h"

// 최초 초기화
void domain_hash_set_table(DomainPolicy** hash_table, size_t bucket_count);

// 도메인 정책 추가 (최초 서버 로딩시)
int domain_hash_insert(const char* domain, const char* policy_name);

// 도메인 정책 매칭
const char* domain_policy_match(const char* domain, char* content);

// 도메인 해쉬값 계산
uint64_t domain_hash_calc(const char* str);


