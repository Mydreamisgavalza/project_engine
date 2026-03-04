#pragma once
#include "common.h"
#include "app_log.h"

#define write_log(level, msg1, msg2) \
    write_log_internal(__FILE__, level, msg1, msg2)

void write_log_internal(const char *file, const char *level, const char *msg1, const char *msg2);
