#pragma once
#include "common.h"
#include "globals.h"
#include "packet_parser.h"
#include "domain_hash.h"
#include "regex_arr.h"
#include "block_handler.h"
#include "index_queue.h"
#include "log.h"

void* packet_worker(void* arg);