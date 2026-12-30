#include "Pipeline.hpp"

namespace Rex32 {
uint32_t CPUPipeline::FetchStage(std::shared_ptr<uint32_t> pc,
                                 std::shared_ptr<CPUMemory> memory) {
  auto mem = memory->getMemory();

  if ((*pc / 4) >= mem->size()) {
    throw std::runtime_error("Invalid fetch location\n");
  }

  uint32_t val = mem->at(*pc / 4);
  *pc += 4;
  return val;
}

std::shared_ptr<Instruction> CPUPipeline::DecodeStage(uint32_t RawInstr) {
  auto &pipelineRegisters = GetPipelineRegisters();
  uint32_t RightShifted = RawInstr >> 26;
  uint32_t opcode = RightShifted & 0x3F;

  std::shared_ptr<Instruction> instr = std::make_shared<Instruction>();

  instr->OgInstr = RawInstr;

  instr->Opcode = opcode;

  checkType(instr);

  switch (instr->Type) {

  case 'R':
    instr->rs1 = (RawInstr >> 16) & 0x1F;
    instr->rs2 = (RawInstr >> 11) & 0x1F;
    instr->rd = (RawInstr >> 21) & 0x1F;
    instr->imm = 0;
    break;

  case 'I':
    instr->rs1 = (RawInstr >> 16) & 0x1F;
    instr->rs2 = 0;
    instr->rd = (RawInstr >> 21) & 0x1F;
    instr->imm = RawInstr & 0xFFFF;
    break;

  case 'S':
    instr->rs1 = (RawInstr >> 16) & 0x1F;
    instr->rs2 = (RawInstr >> 21) & 0x1F;
    instr->rd = 0;
    instr->imm = RawInstr & 0xFFFF;
    break;

  case 'B':
    instr->rs1 = (RawInstr >> 16) & 0x1F;
    instr->rs2 = (RawInstr >> 21) & 0x1F;
    instr->rd = 0;
    instr->imm = RawInstr & 0xFFFF;
    break;

  case 'J':
    if (instr->Opcode == 0x28) {
      instr->rs1 = 0;
      instr->rs2 = 0;
      instr->rd = 0;
      instr->imm = (int16_t)RawInstr & 0xFFFF;
    } else if (instr->Opcode == 0x29) {
      instr->rs1 = 0;
      instr->rs2 = 0;
      instr->rd = (RawInstr >> 21) & 0x1F;
      instr->imm = (int16_t)RawInstr & 0xFFFF;
    } else if (instr->Opcode == 0x2A) {
      instr->rs1 = (RawInstr >> 16) & 0x1F;
      instr->rs2 = 0;
      instr->rd = (RawInstr >> 21) & 0x1F;
      instr->imm = (int16_t)RawInstr & 0xFFFF;
    }
    break;

  default:
    break;
  }
  pipelineRegisters[ID_EX_Next].RawInstr =
      pipelineRegisters[IF_ID_Current].RawInstr;

  return instr;
}

void CPUPipeline::ExecuteStage(std::shared_ptr<uint32_t> pc,
                               std::shared_ptr<bool> haltStatus) {

  auto &PipelineRegisters = GetPipelineRegisters();

  auto &EX_MEM_Next_Reg = PipelineRegisters[EX_MEM_Next];
  auto &ID_EX_Current_Reg = PipelineRegisters[ID_EX_Current];

  EX_MEM_Next_Reg.instr = ID_EX_Current_Reg.instr;
  EX_MEM_Next_Reg.RawInstr = ID_EX_Current_Reg.RawInstr;
  ID_EX_Current_Reg.val = 0;

  if (ID_EX_Current_Reg.instr->Type == 'R') {
    switch (ID_EX_Current_Reg.instr->Opcode) {
    case OP_ADD: {
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) +
                            getRegisterValue(ID_EX_Current_Reg.instr->rs2);
    } break;

    case OP_SUB: {
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) -
                            getRegisterValue(ID_EX_Current_Reg.instr->rs2);
    } break;

    case OP_AND: {
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) &
                            getRegisterValue(ID_EX_Current_Reg.instr->rs2);
    } break;

    case OP_OR: {
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) |
                            getRegisterValue(ID_EX_Current_Reg.instr->rs2);
    } break;

    case OP_XOR: {
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) ^
                            getRegisterValue(ID_EX_Current_Reg.instr->rs2);
    } break;

    case OP_SHL: {
      EX_MEM_Next_Reg.val =
          getRegisterValue(ID_EX_Current_Reg.instr->rs1)
          << (getRegisterValue(ID_EX_Current_Reg.instr->rs2) & 31);
    } break;

    case OP_SHR: {
      EX_MEM_Next_Reg.val =
          getRegisterValue(ID_EX_Current_Reg.instr->rs1) >>
          getRegisterValue((ID_EX_Current_Reg.instr->rs2) & 31);
    } break;

    case OP_SAR: {
      EX_MEM_Next_Reg.val = static_cast<int32_t>(
          getRegisterValue(ID_EX_Current_Reg.instr->rs1)
          << getRegisterValue(ID_EX_Current_Reg.instr->rs2));
    } break;

    case OP_MUL: {
      int16_t result = static_cast<int64_t>(
          static_cast<int32_t>(
              getRegisterValue((ID_EX_Current_Reg.instr->rs1))) *
          static_cast<int64_t>(getRegisterValue(ID_EX_Current_Reg.instr->rs2)));
      EX_MEM_Next_Reg.val = static_cast<uint32_t>(result);
    } break;

    case OP_DIV: {
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs2) != 0) {
        EX_MEM_Next_Reg.val =
            (uint32_t)(int32_t)(getRegisterValue(
                ID_EX_Current_Reg.instr->rs1)) /
            (int32_t)(getRegisterValue(ID_EX_Current_Reg.instr->rs2));
        break;
      } else {
        throw std::runtime_error("Cannot Divide by 0!\n");
      }
    }

    case OP_MOD: {
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs2) != 0) {
        EX_MEM_Next_Reg.val =
            (uint32_t)(int32_t)(getRegisterValue(
                ID_EX_Current_Reg.instr->rs1)) %
            (int32_t)(getRegisterValue(ID_EX_Current_Reg.instr->rs2));
        break;
      } else {
        throw std::runtime_error("Cannot Divide by 0!\n");
      }
    }

    case OP_MOV: {
      EX_MEM_Next_Reg.val = (getRegisterValue(ID_EX_Current_Reg.instr->rs1));
    } break;

    case OP_NOT: {
      EX_MEM_Next_Reg.val = ~(getRegisterValue(ID_EX_Current_Reg.instr->rs1));
    } break;

    case OP_NEG: {
      EX_MEM_Next_Reg.val =
          0 - (getRegisterValue(ID_EX_Current_Reg.instr->rs1));
    } break;

    default:
      throw std::runtime_error("Not a valid register instruction\n");
    }
  } else if (ID_EX_Current_Reg.instr->Type == 'I') {
    switch (ID_EX_Current_Reg.instr->Opcode) {
    case OP_ADDI:
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) +
                            ID_EX_Current_Reg.instr->imm;
      break;

    case OP_SUBI:
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) -
                            ID_EX_Current_Reg.instr->imm;
      break;

    case OP_ANDI:
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) &
                            ID_EX_Current_Reg.instr->imm;
      break;

    case OP_ORI:
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) |
                            ID_EX_Current_Reg.instr->imm;
      break;

    case OP_XORI:
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) ^
                            ID_EX_Current_Reg.instr->imm;
      break;

    case OP_SHLI:
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1)
                            << (ID_EX_Current_Reg.instr->imm & 31);
      break;

    case OP_SHRI:
      EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) >>
                            (ID_EX_Current_Reg.instr->imm & 31);
      break;

    case OP_SARI:
      EX_MEM_Next_Reg.val = static_cast<int32_t>(
          (getRegisterValue(ID_EX_Current_Reg.instr->rs1)) >>
          (ID_EX_Current_Reg.instr->imm & 31));
      break;

    case OP_CMPI:
      break;

    case OP_MOVI:
      EX_MEM_Next_Reg.val = (ID_EX_Current_Reg.instr->imm);
      break;
    default:
      throw std::runtime_error("Not a valid immediate instruction\n");
    }
  } else if (ID_EX_Current_Reg.instr->Type == 'S') {

    EX_MEM_Next_Reg.val = getRegisterValue(ID_EX_Current_Reg.instr->rs1) +
                          ID_EX_Current_Reg.instr->imm;

  } else if (ID_EX_Current_Reg.instr->Type == 'B') {
    switch (ID_EX_Current_Reg.instr->Opcode) {
    case OP_BEQ:
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs1) ==
          getRegisterValue(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BNE:
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs1) !=
          getRegisterValue(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BLT:
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs1) <
          getRegisterValue(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BGE:
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs1) >
          getRegisterValue(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BLTU:
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs1) <=
          getRegisterValue(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BGEU:
      if (getRegisterValue(ID_EX_Current_Reg.instr->rs1) >=
          getRegisterValue(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    default:
      throw std::runtime_error("Not a valid branch instruction\n");
    }
  } else if (ID_EX_Current_Reg.instr->Type == 'J') {
    switch (ID_EX_Current_Reg.instr->Opcode) {
    case OP_JMP:
      *pc += ID_EX_Current_Reg.instr->imm;
      break;

    case OP_JAL:
      EX_MEM_Next_Reg.val = *pc;
      *pc += ID_EX_Current_Reg.instr->imm;
      break;

    case OP_JALR:
      EX_MEM_Next_Reg.val = *pc;
      *pc = (getRegisterValue(ID_EX_Current_Reg.instr->rs1) +
             ID_EX_Current_Reg.instr->imm) &
            ~1;

    default:
      throw std::runtime_error("Not a valid jump instruction\n");
    }
  } else if (ID_EX_Current_Reg.instr->Type == 'P') {
    if (ID_EX_Current_Reg.instr->Opcode == OP_HALT) {
      *haltStatus = true;
    }
  }
}

void CPUPipeline::MemoryStage(std::shared_ptr<CPUMemory> memory) {
  auto &pipelineRegisters = GetPipelineRegisters();

  auto &MEM_WB_Next_Reg = pipelineRegisters[MEM_WB_Next];
  auto &EX_MEM_Current_Reg = pipelineRegisters[EX_MEM_Current];

  MEM_WB_Next_Reg = EX_MEM_Current_Reg;

  if (EX_MEM_Current_Reg.instr->Type == 'S') {
    switch (EX_MEM_Current_Reg.instr->Opcode) {
    case OP_LD:
      MEM_WB_Next_Reg.unsigned_int = memory->ReadMemory(EX_MEM_Current_Reg.val);
      break;

    case OP_LDH:
      MEM_WB_Next_Reg.signed_half =
          static_cast<int16_t>(memory->ReadMemory(EX_MEM_Current_Reg.val));
      break;

    case OP_LDB:
      MEM_WB_Next_Reg.signed_half =
          static_cast<int8_t>(memory->ReadMemory(EX_MEM_Current_Reg.val));
      break;

    case OP_LDUH:
      MEM_WB_Next_Reg.signed_half =
          static_cast<uint16_t>(memory->ReadMemory(EX_MEM_Current_Reg.val));
      break;

    case OP_LDUB:
      MEM_WB_Next_Reg.signed_half =
          static_cast<int8_t>(memory->ReadMemory(EX_MEM_Current_Reg.val));
      break;

    case OP_ST:
      memory->WriteMemory(EX_MEM_Current_Reg.val,
                          getRegisterValue(EX_MEM_Current_Reg.instr->rs2));
      break;

    case OP_STH:
      memory->WriteMemory(EX_MEM_Current_Reg.val,
                          static_cast<uint16_t>(
                              getRegisterValue(EX_MEM_Current_Reg.instr->rs2)));
      break;

    case OP_STB:
      memory->WriteMemory(EX_MEM_Current_Reg.val,
                          static_cast<uint8_t>(
                              getRegisterValue(EX_MEM_Current_Reg.instr->rs2)));
      break;

    default:
      break;
    }
  }
}

void CPUPipeline::WritebackStage() {
  auto &pipelineRegisters = GetPipelineRegisters();

  auto &MEM_WB_Current_Reg = pipelineRegisters[MEM_WB_Current];
  auto cpuReg = getCPURegisters();

  switch (MEM_WB_Current_Reg.instr->Opcode) {
  case OP_LD:
    cpuReg->at(MEM_WB_Current_Reg.instr->rd) = MEM_WB_Current_Reg.unsigned_int;
    break;

  case OP_LDH:
    cpuReg->at(MEM_WB_Current_Reg.instr->rd) = MEM_WB_Current_Reg.signed_half;
    break;

  case OP_LDB:
    cpuReg->at(MEM_WB_Current_Reg.instr->rd) = MEM_WB_Current_Reg.signed_byte;
    break;

  case OP_LDUH:
    cpuReg->at(MEM_WB_Current_Reg.instr->rd) = MEM_WB_Current_Reg.unsigned_half;
    break;

  case OP_LDUB:
    cpuReg->at(MEM_WB_Current_Reg.instr->rd) = MEM_WB_Current_Reg.unsigned_byte;
    break;

  default:
    cpuReg->at(MEM_WB_Current_Reg.instr->rd) = MEM_WB_Current_Reg.val;
    break;
  }
}

void CPUPipeline::checkType(std::shared_ptr<Instruction> instr) {
  if (instr->Opcode >= OP_ADD && instr->Opcode <= OP_NEG) {
    instr->Type = 'R';
  } else if (instr->Opcode >= OP_ADDI && instr->Opcode <= OP_MOVI) {
    instr->Type = 'I';
  } else if (instr->Opcode >= OP_LD && instr->Opcode <= OP_STB) {
    instr->Type = 'S';
  } else if (instr->Opcode >= OP_BEQ && instr->Opcode <= OP_BGEU) {
    instr->Type = 'B';
  } else if (instr->Opcode >= OP_JMP && instr->Opcode <= OP_JALR) {
    instr->Type = 'J';
  } else if (instr->Opcode >= OP_RET && instr->Opcode <= OP_HALT) {
    instr->Type = 'P';
  }
}

uint32_t CPUPipeline::getRegisterValue(uint32_t index) {
  if (index > 32) {
    throw std::runtime_error("Not a valid register\n");
  }

  return getCPURegisters()->at(index);
}

void CPUPipeline::handleHazards() {

  auto &regs = GetPipelineRegisters();
  Hazards->Bubble = false;
  Hazards->Stall = false;

  uint32_t raw = regs[IF_ID_Current].RawInstr;

  if (raw == 0)
    return;

  uint8_t opcode = (raw >> 26) & 0x3F;
  uint8_t rs1 = (raw >> 16) & 0x1F;
  uint8_t rs2 = (raw >> 11) & 0x1F;

  bool usesRs2 = opcode <= OP_NEG || (opcode >= OP_ST && opcode <= OP_BGEU);

  for (auto stage : {ID_EX_Current, EX_MEM_Current}) {

    auto instr = regs[stage].instr;

    if (!instr || regs[stage].RawInstr == 0)
      continue;

    bool writesRegister =
        instr->Type == 'R' || instr->Type == 'I' ||
        (instr->Opcode >= OP_LD && instr->Opcode <= OP_LDUB) ||
        (instr->Type == 'J' && instr->rd != 0);

    if (writesRegister && instr->rd != 0 &&
        (instr->rd == rs1 || (usesRs2 && instr->rd == rs2))) {
      Hazards->Bubble = true;
      Hazards->Stall = true;
      return;
    }
  }
}

} // namespace Rex32
