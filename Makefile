CXX = clang++
CXXFLAGSASM = -Wall -Wextra -Werror -std=c++23 -IAssembler/include
CXXFLAGSSIM = -Wall -Wextra -Werror -std=c++23 -ISimulator/include
TARGETASM = Assembler.out
TARGETSIM = Simulator.out

SIMULATOR_SRC = Simulator/src/main.cpp \
				Simulator/src/Memory.cpp \
				Simulator/src/Pipeline.cpp \
				Simulator/src/PipelineStages.cpp

ASSEMBLER_SRC = Assembler/src/main.cpp \
                Assembler/src/Rex32.cpp

All: Assembler Simulator

Simulator: $(SIMULATOR_SRC)
	$(CXX) $(CXXFLAGSSIM) $(SIMULATOR_SRC) -o $(TARGETSIM)
	./$(TARGETSIM) Program.bin	

Assembler: $(ASSEMBLER_SRC)
	$(CXX) $(CXXFLAGSASM) $(ASSEMBLER_SRC) -o $(TARGETASM)
	./$(TARGETASM) Program.asm

View:
	hexdump -C Program.bin

clean:
	rm -f $(TARGETASM)
	rm -f $(TARGETSIM)
	rm -f Program.bin

.PHONY: clean