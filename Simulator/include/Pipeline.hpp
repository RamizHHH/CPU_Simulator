#pragma once

#include "Hazards.hpp"
#include "Instruction.hpp"
#include "Memory.hpp"
#include <cstdint>
#include <iostream>

namespace Rex32 {

class CPUPipeline {

public:
  CPUPipeline(std::shared_ptr<std::array<uint32_t, 32>> cpuReg)
      : cpuRegisters(cpuReg), Hazards(std::make_shared<HazardSignals>()) {
    InitalizePipelineReg();
  };

  void RunPipeline(std::shared_ptr<uint32_t> pc,
                   std::shared_ptr<bool> haltStatus,
                   std::shared_ptr<CPUMemory> memory);

  // Stages
  uint32_t FetchStage(std::shared_ptr<uint32_t> pc,
                      std::shared_ptr<CPUMemory> memory);
  std::shared_ptr<Instruction> DecodeStage(uint32_t RawInstr);
  void ExecuteStage(std::shared_ptr<uint32_t> pc,
                    std::shared_ptr<bool> haltStatus);
  void MemoryStage(std::shared_ptr<CPUMemory> memory);
  void WritebackStage();

  // Helpers
  void checkType(std::shared_ptr<Instruction> instr);

  void InitalizePipelineReg() {
    for (int i = 0; i < 8; ++i) {
      Pipeline_Reg reg;
      reg.instr = std::make_shared<Instruction>();
      Pipeline_Registers.push_back(reg);
    }
  }

  uint32_t getRegisterValue(uint32_t index);

  void printInstrStages(int Cycle, std::shared_ptr<uint32_t> pc);

  void handleHazards();

  // Getters & Setters
  std::vector<Pipeline_Reg> &GetPipelineRegisters() {
    return Pipeline_Registers;
  };
  std::shared_ptr<std::array<uint32_t, 32>> getCPURegisters() {
    return cpuRegisters;
  };

  std::shared_ptr<HazardSignals> getHazards() { return Hazards; };

private:
  std::vector<Pipeline_Reg> Pipeline_Registers;
  std::shared_ptr<std::array<uint32_t, 32>> cpuRegisters;
  std::shared_ptr<HazardSignals> Hazards;
};

} // namespace Rex32
