#pragma once 
#include "common.h"



void queue_init(IndexQueue* q);

void queue_push(IndexQueue* q, int value);
int queue_pop(IndexQueue* q);


