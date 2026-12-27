CXX = clang++
CXXFLAGS = -Wall -Wextra -Werror -std=c++23 -IAssembler/include
TARGET = Assembler.out

ASSEMBLER_SRC = Assembler/src/main.cpp \
                Assembler/src/Rex32.cpp

Assembler: $(ASSEMBLER_SRC)
	$(CXX) $(CXXFLAGS) $(ASSEMBLER_SRC) -o $(TARGET)
	./$(TARGET) Program.asm

View:
	hexdump -C Program.bin

clean:
	rm -f $(TARGET)

.PHONY: clean