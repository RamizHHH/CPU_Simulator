#include "Rex32.hpp"
#include <fstream>

int main(int argc, char **argv) {

  if (argc < 2) {
    throw std::runtime_error("Invalid number of arguments\n");
  }

  const char *inputPath = argv[1];

  std::ifstream input(inputPath);

  if (!input.is_open()) {
    throw std::runtime_error("Failed to open input\n");
  }

  std::ofstream output("Program.bin", std::ios::binary);

  if (!output.is_open()) {
    throw std::runtime_error("Failed to open output\n");
  }

  Rex32::Rex32Assembler Assembler(input);

  std::vector<uint32_t> instructions = Assembler.ReadInput();

  for (auto instr : instructions) {
    output.write(reinterpret_cast<const char *>(&instr), sizeof(instr));
  }

  output.close();
}