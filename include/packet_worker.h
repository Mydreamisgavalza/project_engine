#pragma once
#include "common.h"
#include "packet_parser.h"
#include "domain_hash.h"
#include "block_handler.h"
#include "regex_arr.h"
#include "log.h"
#include "index_queue.h"
#include "globals.h"

void* packet_worker(void* arg);