CXX ?= g++
STD := -std=c++20
WARN := -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion
INC := -Iinclude

HARDEN_CXXFLAGS := $(STD) -O3 $(WARN) $(INC) -pthread -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
HARDEN_LDFLAGS := -pthread -pie -Wl,-z,relro,-z,now

ASAN_CXXFLAGS := $(STD) -O1 -g $(WARN) $(INC) -pthread -fsanitize=address,undefined -fno-omit-frame-pointer
ASAN_LDFLAGS := -pthread -fsanitize=address,undefined

TSAN_CXXFLAGS := $(STD) -O1 -g $(WARN) $(INC) -pthread -fsanitize=thread -fno-omit-frame-pointer
TSAN_LDFLAGS := -pthread -fsanitize=thread

CORE_SRCS := \
	src/sha256.cpp \
	src/dfa.cpp \
	src/aho_corasick.cpp \
	src/decoders.cpp \
	src/engine.cpp \
	src/chaos.cpp

CLI_SRCS := $(CORE_SRCS) src/main.cpp
TEST_SRCS := $(CORE_SRCS) tests/test_laminar.cpp

.PHONY: all laminar test sanitize tsan check clean

all: laminar

laminar: $(CLI_SRCS) include/*.hpp
	$(CXX) $(HARDEN_CXXFLAGS) $(CLI_SRCS) -o laminar $(HARDEN_LDFLAGS)

test: $(TEST_SRCS) include/*.hpp
	$(CXX) $(STD) -O2 $(WARN) $(INC) -pthread $(TEST_SRCS) -o test_laminar -pthread
	./test_laminar

sanitize: $(TEST_SRCS) include/*.hpp
	$(CXX) $(ASAN_CXXFLAGS) $(TEST_SRCS) -o test_laminar_asan $(ASAN_LDFLAGS)
	./test_laminar_asan

tsan: $(TEST_SRCS) include/*.hpp
	$(CXX) $(TSAN_CXXFLAGS) $(TEST_SRCS) -o test_laminar_tsan $(TSAN_LDFLAGS)
	./test_laminar_tsan --tsan-stress

check: laminar test sanitize tsan
	./laminar chaos
	./laminar redos
	./laminar bench

clean:
	rm -f laminar test_laminar test_laminar_asan test_laminar_tsan *.o *.d
