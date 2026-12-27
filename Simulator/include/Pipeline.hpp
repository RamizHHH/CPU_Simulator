#pragma once

#include "Instruction.hpp"
#include "Memory.hpp"
#include <cstdint>

namespace Rex32 {

class CPUPipeline {

public:
  CPUPipeline() {};

  // Stages
  uint32_t FetchStage(std::shared_ptr<uint32_t> pc,
                      std::shared_ptr<CPUMemory> memory);
  std::shared_ptr<Instruction> DecodeStage(uint32_t RawInstr);
  void ExecuteStage(std::shared_ptr<std::array<uint32_t, 32>> registers,
                    std::shared_ptr<Instruction> Instr,
                    std::shared_ptr<uint32_t> pc,
                    std::shared_ptr<bool> haltStatus);
  void MemoryStage(std::shared_ptr<std::array<uint32_t, 32>> registers,
                   std::shared_ptr<Instruction> Instr);
  void WritebackStage(std::shared_ptr<std::array<uint32_t, 32>> registers,
                      std::shared_ptr<Instruction> Instr);

  // Helpers
  void checkType(std::shared_ptr<Instruction> instr);

  void InitalizePipelineReg() {
    for (int i = 0; i < 8; ++i) {
      Pipeline_Reg reg;
      reg.instr = std::make_shared<Instruction>();
      Pipeline_Registers.push_back(reg);
    }
  }

  // Getters & Setters
  std::vector<Pipeline_Reg> GetPipelineRegisters() {
    return Pipeline_Registers;
  };

private:
  std::vector<Pipeline_Reg> Pipeline_Registers;
};

} // namespace Rex32