#include "Memory.hpp"

#include <fstream>

namespace Rex32 {

uint32_t CPUMemory::ReadMemory(uint32_t offset) {
  if (offset < 0) {
    throw std::runtime_error("Memory offset cannot be less then 0!\n");
  }

  auto memory = getMemory();

  return memory->at(static_cast<int>(offset));
}

void CPUMemory::WriteMemory(uint32_t offset, uint32_t value) {
  if (offset < 0) {
    throw std::runtime_error("Memory offset cannot be less then 0!\n");
  }

  auto memory = getMemory();

  memory->at(static_cast<int>(offset)) = value;
}

void CPUMemory::LoadProgram(std::string filename) {

  std::ifstream file(filename, std::ios::binary);

  if (!file) {
    throw std::runtime_error("Error opening file!\n");
  }

  uint32_t value = 0;
  auto memory = getMemory();

  while (file.read(reinterpret_cast<char *>(&value), sizeof(value))) {
    memory->push_back(value);
  }

  file.close();
}

} // namespace Rex32