#pragma once

#include <memory>
#include <vector>

namespace Rex32 {

class CPUMemory {

public:
  CPUMemory() : Memory(std::make_shared<std::vector<uint32_t>>()) {};

  uint32_t ReadMemory(uint32_t offset);

  void WriteMemory(uint32_t offset, uint32_t value);

  void LoadProgram(std::string filename);

  std::shared_ptr<std::vector<uint32_t>> getMemory() { return Memory; };

private:
  std::shared_ptr<std::vector<uint32_t>> Memory;
};
} // namespace Rex32