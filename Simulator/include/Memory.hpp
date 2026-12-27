#pragma once

#include <vector>

namespace Rex32 {

class CPUMemory {

public:
  CPUMemory() {};

  uint32_t ReadMemory(uint32_t offset);

  void WriteMemory(uint32_t offset, uint32_t value);

  void LoadProgram(std::string filename);

  std::vector<uint32_t> getMemory() { return Memory; };

private:
  std::vector<uint32_t> Memory;
};
} // namespace Rex32