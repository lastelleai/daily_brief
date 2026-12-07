JOBS := $(shell sysctl -n hw.physicalcpu 2>/dev/null || nproc 2>/dev/null || echo 4)
LLVM_CXX := $(firstword $(wildcard /usr/local/opt/llvm/bin/clang++ /opt/homebrew/opt/llvm/bin/clang++))
ifeq ($(origin CXX),default)
CXX := $(if $(LLVM_CXX),$(LLVM_CXX),clang++)
endif
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Werror -pedantic
SANFLAGS := -std=c++20 -g -O1 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
SAN_ENV := UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
LDFLAGS := -lsqlite3 -lcurl -lpthread

GATE := ./governance/bin/lastelle-gate
POLICY := ./policy/controls.json

FW_INC := -Isrc/framework
BUILD_DIR := build/rel
SAN_DIR := build/san

FW_OBJS := \
	$(BUILD_DIR)/framework/json.o \
	$(BUILD_DIR)/framework/audit_ledger.o \
	$(BUILD_DIR)/framework/domain.o \
	$(BUILD_DIR)/framework/config.o \
	$(BUILD_DIR)/framework/http_client.o \
	$(BUILD_DIR)/framework/storage.o

FEAT_OBJS := \
	$(BUILD_DIR)/features/prime_radar/prime_radar.o \
	$(BUILD_DIR)/features/sam_radar/sam_radar.o \
	$(BUILD_DIR)/features/federal_radar/federal_radar.o \
	$(BUILD_DIR)/features/vetting_engine/vetting_engine.o \
	$(BUILD_DIR)/features/broadsheet/broadsheet.o \
	$(BUILD_DIR)/features/mailer/mailer.o \
	$(BUILD_DIR)/features/pitch_builder/pitch_builder.o

APP_OBJS := $(BUILD_DIR)/app/main.o

SAN_FW_OBJS := \
	$(SAN_DIR)/framework/json.o \
	$(SAN_DIR)/framework/audit_ledger.o \
	$(SAN_DIR)/framework/domain.o \
	$(SAN_DIR)/framework/config.o \
	$(SAN_DIR)/framework/http_client.o \
	$(SAN_DIR)/framework/storage.o

SAN_FEAT_OBJS := \
	$(SAN_DIR)/features/prime_radar/prime_radar.o \
	$(SAN_DIR)/features/sam_radar/sam_radar.o \
	$(SAN_DIR)/features/federal_radar/federal_radar.o \
	$(SAN_DIR)/features/vetting_engine/vetting_engine.o \
	$(SAN_DIR)/features/broadsheet/broadsheet.o \
	$(SAN_DIR)/features/mailer/mailer.o \
	$(SAN_DIR)/features/pitch_builder/pitch_builder.o

SAN_TEST_OBJS := $(SAN_DIR)/tests/test_daily_brief.o

ALL_FEAT_INCS := \
	-Isrc/features/prime_radar \
	-Isrc/features/sam_radar \
	-Isrc/features/federal_radar \
	-Isrc/features/vetting_engine \
	-Isrc/features/broadsheet \
	-Isrc/features/mailer \
	-Isrc/features/pitch_builder

.PHONY: all governance-gate test verify clean

all: bin/lastelle-brief

governance-gate:
	$(MAKE) -j$(JOBS) -C governance all

$(BUILD_DIR)/framework/json.o: src/framework/json.cpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/framework/audit_ledger.o: src/framework/audit_ledger.cpp src/framework/audit_ledger.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/framework/domain.o: src/framework/domain.cpp src/framework/domain.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/framework/config.o: src/framework/config.cpp src/framework/config.hpp src/framework/domain.hpp src/framework/audit_ledger.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/framework/http_client.o: src/framework/http_client.cpp src/framework/http_client.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/framework/storage.o: src/framework/storage.cpp src/framework/storage.hpp src/framework/domain.hpp src/framework/audit_ledger.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/features/prime_radar/prime_radar.o: src/features/prime_radar/prime_radar.cpp src/features/prime_radar/prime_radar.hpp src/framework/domain.hpp src/framework/http_client.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/prime_radar -c $< -o $@

$(BUILD_DIR)/features/sam_radar/sam_radar.o: src/features/sam_radar/sam_radar.cpp src/features/sam_radar/sam_radar.hpp src/framework/domain.hpp src/framework/http_client.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/sam_radar -c $< -o $@

$(BUILD_DIR)/features/federal_radar/federal_radar.o: src/features/federal_radar/federal_radar.cpp src/features/federal_radar/federal_radar.hpp src/framework/domain.hpp src/framework/http_client.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/federal_radar -c $< -o $@

$(BUILD_DIR)/features/vetting_engine/vetting_engine.o: src/features/vetting_engine/vetting_engine.cpp src/features/vetting_engine/vetting_engine.hpp src/framework/domain.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/vetting_engine -c $< -o $@

$(BUILD_DIR)/features/broadsheet/broadsheet.o: src/features/broadsheet/broadsheet.cpp src/features/broadsheet/broadsheet.hpp src/framework/domain.hpp src/framework/audit_ledger.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/broadsheet -c $< -o $@

$(BUILD_DIR)/features/mailer/mailer.o: src/features/mailer/mailer.cpp src/features/mailer/mailer.hpp src/framework/http_client.hpp src/framework/audit_ledger.hpp src/framework/config.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/mailer -c $< -o $@

$(BUILD_DIR)/features/pitch_builder/pitch_builder.o: src/features/pitch_builder/pitch_builder.cpp src/features/pitch_builder/pitch_builder.hpp src/framework/domain.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/pitch_builder -c $< -o $@

$(BUILD_DIR)/app/main.o: src/app/main.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) $(ALL_FEAT_INCS) -c $< -o $@

bin/lastelle-brief: $(FW_OBJS) $(FEAT_OBJS) $(APP_OBJS)
	@mkdir -p bin
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(SAN_DIR)/framework/json.o: src/framework/json.cpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -c $< -o $@

$(SAN_DIR)/framework/audit_ledger.o: src/framework/audit_ledger.cpp src/framework/audit_ledger.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -c $< -o $@

$(SAN_DIR)/framework/domain.o: src/framework/domain.cpp src/framework/domain.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -c $< -o $@

$(SAN_DIR)/framework/config.o: src/framework/config.cpp src/framework/config.hpp src/framework/domain.hpp src/framework/audit_ledger.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -c $< -o $@

$(SAN_DIR)/framework/http_client.o: src/framework/http_client.cpp src/framework/http_client.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -c $< -o $@

$(SAN_DIR)/framework/storage.o: src/framework/storage.cpp src/framework/storage.hpp src/framework/domain.hpp src/framework/audit_ledger.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -c $< -o $@

$(SAN_DIR)/features/prime_radar/prime_radar.o: src/features/prime_radar/prime_radar.cpp src/features/prime_radar/prime_radar.hpp src/framework/domain.hpp src/framework/http_client.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -Isrc/features/prime_radar -c $< -o $@

$(SAN_DIR)/features/sam_radar/sam_radar.o: src/features/sam_radar/sam_radar.cpp src/features/sam_radar/sam_radar.hpp src/framework/domain.hpp src/framework/http_client.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -Isrc/features/sam_radar -c $< -o $@

$(SAN_DIR)/features/federal_radar/federal_radar.o: src/features/federal_radar/federal_radar.cpp src/features/federal_radar/federal_radar.hpp src/framework/domain.hpp src/framework/http_client.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -Isrc/features/federal_radar -c $< -o $@

$(SAN_DIR)/features/vetting_engine/vetting_engine.o: src/features/vetting_engine/vetting_engine.cpp src/features/vetting_engine/vetting_engine.hpp src/framework/domain.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -Isrc/features/vetting_engine -c $< -o $@

$(SAN_DIR)/features/broadsheet/broadsheet.o: src/features/broadsheet/broadsheet.cpp src/features/broadsheet/broadsheet.hpp src/framework/domain.hpp src/framework/audit_ledger.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -Isrc/features/broadsheet -c $< -o $@

$(SAN_DIR)/features/mailer/mailer.o: src/features/mailer/mailer.cpp src/features/mailer/mailer.hpp src/framework/http_client.hpp src/framework/audit_ledger.hpp src/framework/config.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -Isrc/features/mailer -c $< -o $@

$(SAN_DIR)/features/pitch_builder/pitch_builder.o: src/features/pitch_builder/pitch_builder.cpp src/features/pitch_builder/pitch_builder.hpp src/framework/domain.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) -Isrc/features/pitch_builder -c $< -o $@

$(SAN_DIR)/tests/test_daily_brief.o: tests/test_daily_brief.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(SANFLAGS) $(FW_INC) $(ALL_FEAT_INCS) -c $< -o $@

bin/test_daily_brief: $(SAN_FW_OBJS) $(SAN_FEAT_OBJS) $(SAN_TEST_OBJS)
	@mkdir -p bin
	$(CXX) $(SANFLAGS) $^ -o $@ $(LDFLAGS)

test: governance-gate all bin/test_daily_brief
	$(SAN_ENV) ./bin/test_daily_brief
	$(GATE) --scan . --policy $(POLICY)
	$(GATE) --check-symbols $(BUILD_DIR)
	$(GATE) --check-symbols $(SAN_DIR)
	$(GATE) --check-config . --policy $(POLICY)
	$(GATE) --check-format .
	$(GATE) --analyze .

verify: test

clean:
	rm -rf build bin
	$(MAKE) -C governance clean
