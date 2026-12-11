CXX      ?= q++ -Vgcc_ntox86_64
CXXFLAGS := -std=gnu++17 -O2 -Wall -Wextra -D_QNX_SOURCE -Isrc
BUILD    := build

TARGETS  := $(BUILD)/aegis_resmgr $(BUILD)/can_sim $(BUILD)/aegis_dash

.PHONY: all clean

all: $(TARGETS)

$(BUILD)/aegis_resmgr: src/aegis_resmgr.cpp src/vector_engine.hpp
	$(CXX) $(CXXFLAGS) src/aegis_resmgr.cpp -o $@ -lslog2

$(BUILD)/can_sim: src/can_sim.cpp src/vector_engine.hpp
	$(CXX) $(CXXFLAGS) src/can_sim.cpp -o $@

$(BUILD)/aegis_dash: src/aegis_dash.cpp
	$(CXX) $(CXXFLAGS) src/aegis_dash.cpp -o $@

clean:
	rm -f $(TARGETS)