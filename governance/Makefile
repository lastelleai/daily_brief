LLVM_CXX := $(firstword $(wildcard /usr/local/opt/llvm/bin/clang++ /opt/homebrew/opt/llvm/bin/clang++))
ifeq ($(origin CXX),default)
CXX := $(if $(LLVM_CXX),$(LLVM_CXX),clang++)
endif
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Werror -pedantic

FW_INC := -Isrc/framework
BUILD_DIR := build/rel

FW_OBJS := $(BUILD_DIR)/framework/json.o $(BUILD_DIR)/framework/policy.o $(BUILD_DIR)/framework/audit_ledger.o
FEAT_OBJS := \
	$(BUILD_DIR)/features/comment_gate/comment_gate.o \
	$(BUILD_DIR)/features/boundary_gate/boundary_gate.o \
	$(BUILD_DIR)/features/timer_gate/timer_gate.o \
	$(BUILD_DIR)/features/antipattern_gate/antipattern_gate.o \
	$(BUILD_DIR)/features/fs_gate/fs_gate.o \
	$(BUILD_DIR)/features/abstraction_gate/abstraction_gate.o \
	$(BUILD_DIR)/features/module_graph_gate/module_graph_gate.o \
	$(BUILD_DIR)/features/format_gate/format_gate.o \
	$(BUILD_DIR)/features/static_analysis_gate/static_analysis_gate.o \
	$(BUILD_DIR)/features/config_gate/config_gate.o \
	$(BUILD_DIR)/features/sandbox_gate/sandbox_gate.o
APP_OBJS := $(BUILD_DIR)/app/main_gate.o

ALL_FEAT_INCS := \
	-Isrc/features/comment_gate \
	-Isrc/features/boundary_gate \
	-Isrc/features/timer_gate \
	-Isrc/features/antipattern_gate \
	-Isrc/features/fs_gate \
	-Isrc/features/abstraction_gate \
	-Isrc/features/module_graph_gate \
	-Isrc/features/format_gate \
	-Isrc/features/static_analysis_gate \
	-Isrc/features/config_gate \
	-Isrc/features/sandbox_gate

.PHONY: all verify clean

all: bin/lastelle-gate

$(BUILD_DIR)/framework/json.o: src/framework/json.cpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/framework/policy.o: src/framework/policy.cpp src/framework/policy.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/framework/audit_ledger.o: src/framework/audit_ledger.cpp src/framework/audit_ledger.hpp src/framework/json.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -c $< -o $@

$(BUILD_DIR)/features/comment_gate/comment_gate.o: src/features/comment_gate/comment_gate.cpp src/features/comment_gate/comment_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/comment_gate -c $< -o $@

$(BUILD_DIR)/features/boundary_gate/boundary_gate.o: src/features/boundary_gate/boundary_gate.cpp src/features/boundary_gate/boundary_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/boundary_gate -c $< -o $@

$(BUILD_DIR)/features/timer_gate/timer_gate.o: src/features/timer_gate/timer_gate.cpp src/features/timer_gate/timer_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/timer_gate -c $< -o $@

$(BUILD_DIR)/features/antipattern_gate/antipattern_gate.o: src/features/antipattern_gate/antipattern_gate.cpp src/features/antipattern_gate/antipattern_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/antipattern_gate -c $< -o $@

$(BUILD_DIR)/features/fs_gate/fs_gate.o: src/features/fs_gate/fs_gate.cpp src/features/fs_gate/fs_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/fs_gate -c $< -o $@

$(BUILD_DIR)/features/abstraction_gate/abstraction_gate.o: src/features/abstraction_gate/abstraction_gate.cpp src/features/abstraction_gate/abstraction_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/abstraction_gate -c $< -o $@

$(BUILD_DIR)/features/module_graph_gate/module_graph_gate.o: src/features/module_graph_gate/module_graph_gate.cpp src/features/module_graph_gate/module_graph_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/module_graph_gate -c $< -o $@

$(BUILD_DIR)/features/format_gate/format_gate.o: src/features/format_gate/format_gate.cpp src/features/format_gate/format_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/format_gate -c $< -o $@

$(BUILD_DIR)/features/static_analysis_gate/static_analysis_gate.o: src/features/static_analysis_gate/static_analysis_gate.cpp src/features/static_analysis_gate/static_analysis_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/static_analysis_gate -c $< -o $@

$(BUILD_DIR)/features/config_gate/config_gate.o: src/features/config_gate/config_gate.cpp src/features/config_gate/config_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/config_gate -c $< -o $@

$(BUILD_DIR)/features/sandbox_gate/sandbox_gate.o: src/features/sandbox_gate/sandbox_gate.cpp src/features/sandbox_gate/sandbox_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) -Isrc/features/sandbox_gate -c $< -o $@

$(BUILD_DIR)/app/main_gate.o: src/app/main_gate.cpp src/features/fs_gate/fs_gate.hpp src/features/sandbox_gate/sandbox_gate.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(FW_INC) $(ALL_FEAT_INCS) -c $< -o $@

bin/lastelle-gate: $(FW_OBJS) $(FEAT_OBJS) $(APP_OBJS)
	@mkdir -p bin
	$(CXX) $(CXXFLAGS) $^ -o $@

verify: all
	./bin/lastelle-gate --scan . --policy policy/controls.json
	./bin/lastelle-gate --check-symbols $(BUILD_DIR)
	./bin/lastelle-gate --check-format .
	./bin/lastelle-gate --analyze .

clean:
	rm -rf build bin
