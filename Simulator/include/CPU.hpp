#pragma once

#include "Memory.hpp"
#include "Pipeline.hpp"
#include <array>
#include <cstdint>

namespace Rex32 {

class CPU {

public:
  CPU()
      : halted(false), pc(std::make_shared<uint32_t>()),
        reg(std::make_shared<std::array<uint32_t, 32>>()),
        Memory(std::make_shared<CPUMemory>()),
        Pipeline(std::make_shared<CPUPipeline>(Memory)) {};

  ~CPU() = default;

  // Getters & Setters
  bool getHaltStatus() { return halted; };

  void setHaltStatus(bool status) { halted = status; };

  std::shared_ptr<uint32_t> getPC() { return pc; };

  void setPC(uint32_t val) { *pc = val; };

  uint32_t getRegisterValue(int regNum) { return reg->at(regNum); };

  void setRegisterValue(int regNum, uint32_t value) {
    reg->at(regNum) = value;
  };

  std::shared_ptr<std::array<uint32_t, 32>> getRegisters() { return reg; };
  std::shared_ptr<CPUMemory> getMemory() { return Memory; };

private:
  bool halted;
  std::shared_ptr<uint32_t> pc;
  std::shared_ptr<std::array<uint32_t, 32>> reg;
  std::shared_ptr<CPUMemory> Memory;
  std::shared_ptr<CPUPipeline> Pipeline;
};

} // namespace Rex32