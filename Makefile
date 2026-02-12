# 1. 컴파일 옵션
CC = gcc
CFLAGS = -I./include
LDFLAGS = -lpcap -lpthread

# 2. 실행 파일 이름
TARGET = engine

# 3. 소스파일 추가시 한칸 띄고 추가 -> ex) src/main.c src/utils.c
SRCS = src/main.c

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET)
