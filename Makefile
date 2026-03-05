# 1. 컴파일 옵션
CC = gcc
CFLAGS = -g -O0 -I./include -I/usr/include/mysql
LDFLAGS = -L/usr/lib64/mysql
LIBS = -lpcap -lpthread -lmysqlclient -lcurl

# 2. 실행 파일 이름
TARGET = engine

# 3. 소스파일 추가시 한칸 띄고 추가 -> ex) src/main.c src/utils.c
SRCS = src/main.c src/database_manager.c src/domain_hash.c src/globals.c src/index_queue.c src/packet_parser.c src/packet_worker.c \
src/fastapi_worker.c src/log_worker.c src/policy_worker.c src/regex_arr.c src/block_handler.c src/policy_reload.c src/fastapi_recheck.c \
src/app_log.c src/policy_free.c

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS) $(LIBS)

clean:
	rm -f $(TARGET)
