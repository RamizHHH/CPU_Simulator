#include "Pipeline.hpp"
#include <iomanip>

namespace Rex32 {

void CPUPipeline::RunPipeline(std::shared_ptr<uint32_t> pc,
                              std::shared_ptr<bool> haltStatus,
                              std::shared_ptr<CPUMemory> memory) {
  int cycle = 0;
  auto &pipelineRegisters = GetPipelineRegisters();

  do {
    pipelineRegisters[IF_ID_Next] = {};
    pipelineRegisters[ID_EX_Next] = {};
    pipelineRegisters[EX_MEM_Next] = {};
    pipelineRegisters[MEM_WB_Next] = {};

    handleHazards();

    if (Hazards->Stall) {
      pipelineRegisters[IF_ID_Next] = pipelineRegisters[IF_ID_Current];
    } else {
      if (*haltStatus == false && (*pc / 4) < memory->getMemory()->size()) {
        pipelineRegisters[IF_ID_Next].RawInstr = FetchStage(pc, memory);
      }

      if (*haltStatus == false &&
          pipelineRegisters[IF_ID_Current].RawInstr != 0) {
        pipelineRegisters[ID_EX_Next].instr =
            DecodeStage(pipelineRegisters[IF_ID_Current].RawInstr);
      }
    }

    if (*haltStatus == false &&
        pipelineRegisters[ID_EX_Current].instr != NULL) {
      ExecuteStage(pc, haltStatus);
    }

    if (pipelineRegisters[EX_MEM_Current].instr != NULL) {
      MemoryStage(memory);
    }

    if (pipelineRegisters[MEM_WB_Current].instr != NULL) {
      WritebackStage();
    }

    pipelineRegisters[IF_ID_Current] = pipelineRegisters[IF_ID_Next];
    pipelineRegisters[ID_EX_Current] = pipelineRegisters[ID_EX_Next];
    pipelineRegisters[EX_MEM_Current] = pipelineRegisters[EX_MEM_Next];
    pipelineRegisters[MEM_WB_Current] = pipelineRegisters[MEM_WB_Next];

    printInstrStages(cycle, pc);

    cycle++;

  } while (*haltStatus == false ||
           pipelineRegisters[IF_ID_Current].RawInstr != 0 ||
           pipelineRegisters[ID_EX_Current].instr != NULL ||
           pipelineRegisters[EX_MEM_Current].instr != NULL ||
           pipelineRegisters[MEM_WB_Current].instr != NULL);
}

void CPUPipeline::printInstrStages(int Cycle, std::shared_ptr<uint32_t> pc) {
  std::cout << "====================================================\n" << "\n";

  std::cout << "Cycle: " << Cycle << std::endl;

  std::cout << "PC: 0x" << std::hex << std::setfill('0') << std::setw(8) << *pc
            << std::endl;
  std::cout << "Instr in Pipeline Per Stage" << std::endl;

  std::cout << "Fetch: 0x" << std::hex << std::setfill('0') << std::setw(8)
            << GetPipelineRegisters().at(IF_ID_Current).RawInstr << std::endl;

  if (GetPipelineRegisters().at(ID_EX_Current).RawInstr != 0) {
    std::cout << "Decode: 0x" << std::hex << std::setfill('0') << std::setw(8)
              << GetPipelineRegisters().at(ID_EX_Current).RawInstr << std::endl;
  }

  if (GetPipelineRegisters().at(EX_MEM_Current).RawInstr != 0) {
    std::cout << "Execute: 0x" << std::hex << std::setfill('0') << std::setw(8)
              << GetPipelineRegisters().at(EX_MEM_Current).RawInstr
              << std::endl;
  }

  if (GetPipelineRegisters().at(MEM_WB_Current).RawInstr != 0) {
    std::cout << "Memory/Writeback: 0x" << std::hex << std::setfill('0')
              << std::setw(8)
              << GetPipelineRegisters().at(MEM_WB_Current).RawInstr
              << std::endl;
  }

  std::cout << "\n";

  std::cout
      << "Registers\n----------------------------------------------------\n";

  std::cout << std::dec << "R1: " << getRegisterValue(1) << " " << std::dec
            << "R2: " << getRegisterValue(2) << " " << std::dec
            << "R3: " << getRegisterValue(3) << " " << std::dec
            << "R4: " << getRegisterValue(4) << " " << std::dec
            << "R5: " << getRegisterValue(5) << std::endl
            << std::dec << "R6: " << getRegisterValue(6) << " " << std::dec
            << "R7: " << getRegisterValue(7) << " " << std::dec
            << "R8: " << getRegisterValue(8) << " " << std::dec
            << "R9: " << getRegisterValue(9) << " " << std::dec
            << "R10: " << getRegisterValue(10) << std::endl
            << std::endl;

  std::cout << "====================================================\n" << "\n";
}

} // namespace Rex32
