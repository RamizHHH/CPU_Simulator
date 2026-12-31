#pragma once

#include "Memory.hpp"
#include "Pipeline.hpp"
#include <array>
#include <cstdint>

namespace Rex32 {

class CPU {

public:
  CPU()
      : haltStatus(std::make_shared<bool>()), pc(std::make_shared<uint32_t>()),
        reg(std::make_shared<std::array<uint32_t, 32>>()),
        Memory(std::make_shared<CPUMemory>()),
        Pipeline(std::make_shared<CPUPipeline>(reg)) {};

  ~CPU() = default;

  // Getters & Setters

  std::shared_ptr<bool> getHalt() { return haltStatus; };

  std::shared_ptr<uint32_t> getPC() { return pc; };

  void setPC(uint32_t val) { *pc = val; };

  uint32_t getRegisterValue(int regNum) { return reg->at(regNum); };

  void setRegisterValue(int regNum, uint32_t value) {
    reg->at(regNum) = value;
  };

  std::shared_ptr<std::array<uint32_t, 32>> getRegisters() { return reg; };
  std::shared_ptr<CPUMemory> getMemory() { return Memory; };
  std::shared_ptr<CPUPipeline> getPipeline() { return Pipeline; };

  void runPipeline() { Pipeline->RunPipeline(pc, haltStatus, Memory); };

private:
  std::shared_ptr<bool> haltStatus;
  std::shared_ptr<uint32_t> pc;
  std::shared_ptr<std::array<uint32_t, 32>> reg;
  std::shared_ptr<CPUMemory> Memory;
  std::shared_ptr<CPUPipeline> Pipeline;
};

} // namespace Rex32