#pragma once 
#include "common.h"
#include "structures.h"


void index_queue_init(IndexQueue* q);

void index_queue_push(IndexQueue* q, int value);
int index_queue_pop(IndexQueue* q);


