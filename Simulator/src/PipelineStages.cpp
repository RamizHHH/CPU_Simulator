#include "Pipeline.hpp"

namespace Rex32 {
uint32_t CPUPipeline::FetchStage(std::shared_ptr<uint32_t> pc,
                                 std::shared_ptr<CPUMemory> memory) {
  auto mem = memory->getMemory();

  uint32_t val = mem.at(*pc);
  *pc += 4;
  return val;
}

std::shared_ptr<Instruction> CPUPipeline::DecodeStage(uint32_t RawInstr) {
  uint32_t RightShifted = RawInstr >> 26;
  uint32_t opcode = RightShifted & 0x3F;

  std::shared_ptr<Instruction> instr =
      std::make_shared<Instruction>(Instruction{0});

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

  return instr;
}

void CPUPipeline::ExecuteStage(
    std::shared_ptr<std::array<uint32_t, 32>> registers,
    std::shared_ptr<Instruction> Instr, std::shared_ptr<uint32_t> pc,
    std::shared_ptr<bool> haltStatus) {

  auto PipelineRegisters = GetPipelineRegisters();

  auto ID_EX_Next_Reg = Pipeline_Registers[ID_EX_Next];
  auto ID_EX_Current_Reg = Pipeline_Registers[ID_EX_Current];

  ID_EX_Next_Reg.instr = ID_EX_Current_Reg.instr;
  ID_EX_Next_Reg.RawInstr = ID_EX_Current_Reg.RawInstr;
  ID_EX_Current_Reg.val = 0;

  if (Instr->Type == 'R') {
    switch (Instr->Opcode) {
    case OP_ADD:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) +
                           registers->at(ID_EX_Current_Reg.instr->rs2);
      break;

    case OP_SUB:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) -
                           registers->at(ID_EX_Current_Reg.instr->rs2);
      break;

    case OP_AND:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) &
                           registers->at(ID_EX_Current_Reg.instr->rs2);
      break;

    case OP_OR:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) |
                           registers->at(ID_EX_Current_Reg.instr->rs2);
      break;

    case OP_XOR:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) ^
                           registers->at(ID_EX_Current_Reg.instr->rs2);
      break;

    case OP_SHL:
      ID_EX_Next_Reg.val =
          registers->at(ID_EX_Current_Reg.instr->rs1)
          << (registers->at(ID_EX_Current_Reg.instr->rs2) & 31);
      break;

    case OP_SHR:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) >>
                           (registers->at(ID_EX_Current_Reg.instr->rs2) & 31);
      break;

    case OP_SAR:
      ID_EX_Next_Reg.val = (int32_t)registers->at(ID_EX_Current_Reg.instr->rs1)
                           << registers->at(ID_EX_Current_Reg.instr->rs2);
      break;

    case OP_MUL:
      int16_t result =
          (int64_t)(int32_t)registers->at(ID_EX_Current_Reg.instr->rs1) *
          (int64_t)registers->at(ID_EX_Current_Reg.instr->rs2);
      ID_EX_Next_Reg.val = (uint32_t)result;
      break;

    case OP_DIV:
      if (registers->at(ID_EX_Current_Reg.instr->rs2) != 0) {
        ID_EX_Next_Reg.val =
            (uint32_t)(int32_t)(registers->at(ID_EX_Current_Reg.instr->rs1)) /
            (int32_t)(registers->at(ID_EX_Current_Reg.instr->rs2));
        break;
      } else {
        throw std::runtime_error("Cannot Divide by 0!\n");
      }

    case OP_MOD:
      if (registers->at(ID_EX_Current_Reg.instr->rs2) != 0) {
        ID_EX_Next_Reg.val =
            (uint32_t)(int32_t)(registers->at(ID_EX_Current_Reg.instr->rs1)) %
            (int32_t)(registers->at(ID_EX_Current_Reg.instr->rs2));
        break;
      } else {
        throw std::runtime_error("Cannot Divide by 0!\n");
      }

    case OP_MOV:
      ID_EX_Next_Reg.val = (registers->at(ID_EX_Current_Reg.instr->rs1));
      break;

    case OP_NOT:
      ID_EX_Next_Reg.val = ~(registers->at(ID_EX_Current_Reg.instr->rs1));
      break;

    case OP_NEG:
      ID_EX_Next_Reg.val = 0 - (registers->at(ID_EX_Current_Reg.instr->rs1));
      break;

    default:
      throw std::runtime_error("Not a valid register instruction\n");
    }
  } else if (Instr->Type == 'I') {
    switch (Instr->Opcode) {
    case OP_ADDI:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) +
                           ID_EX_Current_Reg.instr->imm;
      break;

    case OP_SUBI:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) -
                           ID_EX_Current_Reg.instr->imm;
      break;

    case OP_ANDI:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) &
                           ID_EX_Current_Reg.instr->imm;
      break;

    case OP_ORI:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) |
                           ID_EX_Current_Reg.instr->imm;
      break;

    case OP_XORI:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) ^
                           ID_EX_Current_Reg.instr->imm;
      break;

    case OP_SHLI:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1)
                           << (ID_EX_Current_Reg.instr->imm & 31);
      break;

    case OP_SHRI:
      ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) >>
                           (ID_EX_Current_Reg.instr->imm & 31);
      break;

    case OP_SARI:
      ID_EX_Next_Reg.val =
          (int32_t)(registers->at(ID_EX_Current_Reg.instr->rs1)) >>
          (ID_EX_Current_Reg.instr->imm & 31);
      break;

    case OP_CMPI:
      break;

    case OP_MOVI:
      ID_EX_Next_Reg.val = (ID_EX_Current_Reg.instr->imm);
      break;
    default:
      throw std::runtime_error("Not a valid immediate instruction\n");
    }
  } else if (Instr->Type == 'S') {

    ID_EX_Next_Reg.val = registers->at(ID_EX_Current_Reg.instr->rs1) +
                         ID_EX_Current_Reg.instr->imm;

  } else if (Instr->Type == 'B') {
    switch (Instr->Opcode) {
    case OP_BEQ:
      if (registers->at(ID_EX_Current_Reg.instr->rs1) ==
          registers->at(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BNE:
      if (registers->at(ID_EX_Current_Reg.instr->rs1) !=
          registers->at(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BLT:
      if (registers->at(ID_EX_Current_Reg.instr->rs1) <
          registers->at(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BGE:
      if (registers->at(ID_EX_Current_Reg.instr->rs1) >
          registers->at(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BLTU:
      if (registers->at(ID_EX_Current_Reg.instr->rs1) <=
          registers->at(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    case OP_BGEU:
      if (registers->at(ID_EX_Current_Reg.instr->rs1) >=
          registers->at(ID_EX_Current_Reg.instr->rs2)) {
        *pc += ID_EX_Current_Reg.instr->imm;
      }
      break;

    default:
      throw std::runtime_error("Not a valid branch instruction\n");
    }
  } else if (Instr->Type == 'J') {
    switch (Instr->Opcode) {
    case OP_JMP:
      *pc += ID_EX_Current_Reg.instr->imm;
      break;

    case OP_JAL:
      ID_EX_Next_Reg.val = *pc;
      *pc += ID_EX_Current_Reg.instr->imm;
      break;

    case OP_JALR:
      ID_EX_Next_Reg.val = *pc;
      *pc = (registers->at(ID_EX_Current_Reg.instr->rs1) +
             ID_EX_Current_Reg.instr->imm) &
            ~1;

    default:
      throw std::runtime_error("Not a valid jump instruction\n");
    }
  } else if (Instr->Type == 'P') {
    if (Instr->Opcode == OP_HALT) {
      *haltStatus = true;
    }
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

} // namespace Rex32