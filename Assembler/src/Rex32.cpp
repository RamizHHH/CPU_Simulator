#include "Rex32.hpp"
#include "Definitions.hpp"

namespace Rex32 {

std::vector<uint32_t> Rex32Assembler::ReadInput() {

  std::vector<uint32_t> instructions;

  if (!Input) {
    throw std::runtime_error("Invalid File Input\n");
  }

  std::string line;
  currentAddress = 0;
  while (std::getline(Input, line)) {
    if (CheckLabel(line)) {
      AddLabelToMap(line);
    } else {
      currentAddress += 4;
    }
  }

  Input.clear();
  Input.seekg(0);
  currentAddress = 0;
  while (std::getline(Input, line)) {

    if (CheckLabel(line) == true) {
      continue;
    }
    uint32_t instr = AssembleLine(line);

    instructions.push_back(instr);

    currentAddress += 4;
  }

  return instructions;
}

uint32_t Rex32Assembler::AssembleLine(std::string line) {
  std::vector<std::string> tokens;

  std::string token;

  for (auto &ch : line) {
    if (ch == ' ' || ch == ',' || ch == '\t' || ch == 'n') {

      if (!token.empty()) {
        tokens.push_back(token);
        token.clear();
      }
    } else {
      token += ch;
    }
  }

  if (!token.empty()) {
    tokens.push_back(token);
  }

  if (tokens.empty()) {
    return 0;
  }

  return checkInstr(tokens);
}

uint32_t Rex32Assembler::checkInstr(std::vector<std::string> tokens) {

  uint8_t opcode = opcodeTable[tokens[0]];

  if (opcode >= 0x01 && opcode <= 0x0F) {

    int rd = parseRegister(tokens[1]);
    int rs1 = parseRegister(tokens[2]);
    int rs2 = parseRegister(tokens[3]);

    return EncodeR(opcode, rd, rs1, rs2);
  } else if (opcode >= 0x10 && opcode <= 0x19) {

    if (opcode == Opcode::OP_MOVI) {
      int rd = parseRegister(tokens[1]);
      int imm = std::strtol(tokens[2].c_str(), NULL, 0);

      return EncodeI(opcode, rd, 0, imm);

    }

    else {
      int rd = parseRegister(tokens[1]);
      int rs1 = parseRegister(tokens[2]);
      int imm = std::strtol(tokens[3].c_str(), NULL, 0);

      return EncodeI(opcode, rd, rs1, imm);
    }

  } else if (opcode >= 0x1A && opcode <= 0x1F) {

    if (opcode <= 0x1E) {
      int rd = parseRegister(tokens[1]);
      int rs1 = parseRegister(cleanToken(tokens[2]));
      int imm = std::strtol(tokens[4].c_str(), NULL, 0);

      return EncodeI(opcode, rd, rs1, imm);
    }

    else if (opcode > 0x1E && opcode <= 0x21) {
      int rs2 = parseRegister(tokens[1]);
      int rs1 = parseRegister(cleanToken(tokens[2]));
      int imm = std::strtol(tokens[4].c_str(), NULL, 0);

      return EncodeS(opcode, rs2, rs1, imm);
    }
  } else if (opcode >= 0x22 && opcode <= 0x27) {

    int rs2 = parseRegister(tokens[1]);
    int rs1 = parseRegister(tokens[2]);
    std::string label = tokens[3];

    int16_t imm = LabelEncode(label);

    return EncodeB(opcode, rs2, rs1, imm);

  } else if (opcode >= 0x28 && opcode <= 0x2A) {
    if (opcode == 0x28) {
      std::string label = tokens[1];

      int16_t imm = LabelEncode(label);

      return (EncodeJ(opcode, 0, 0, imm));
    } else if (opcode == 0x29) {
      int rd = parseRegister(tokens[1]);
      std::string label = tokens[2];

      int16_t imm = LabelEncode(label);

      return (EncodeJ(opcode, 0, rd, imm));
    } else if (opcode == 0x2A) {
      int rd = parseRegister(tokens[1]);
      int rs1 = parseRegister(tokens[2]);
      std::string label = tokens[3];

      int16_t imm = LabelEncode(label);

      return (EncodeJ(opcode, rs1, rd, imm));
    }
  } else if (opcode == 0x2E) {
    int rd = 0;
    int rs1 = 1;

    int16_t imm = 0;

    return (EncodeJ(0x2A, rs1, rd, imm));
  } else if (opcode >= 0x32) {
    return EncodeP(opcode);
  }
  return 0;
}

uint32_t Rex32Assembler::EncodeR(uint8_t opcode, int rd, int rs1, int rs2) {

  return ((uint32_t)opcode << 26) | ((uint32_t)rd << 21) |
         ((uint32_t)rs1 << 16) | ((uint32_t)rs2 << 11);
}

uint32_t Rex32Assembler::EncodeI(uint8_t opcode, uint8_t rd, uint8_t rs1,
                                 int16_t imm) {
  return ((uint32_t)opcode << 26) | ((uint32_t)rd << 21) |
         ((uint32_t)rs1 << 16) | ((uint16_t)imm);
}

uint32_t Rex32Assembler::EncodeS(uint8_t opcode, uint8_t rs2, uint8_t rs1,
                                 int16_t imm) {
  return ((uint32_t)opcode << 26) | ((uint32_t)rs2 << 21) |
         ((uint32_t)rs1 << 16) | ((uint16_t)imm);
}

uint32_t Rex32Assembler::EncodeB(uint8_t opcode, uint8_t rs2, uint8_t rs1,
                                 int16_t LabelAddress) {
  return ((uint32_t)opcode << 26) | ((uint32_t)rs2 << 21) |
         ((uint32_t)rs1 << 16) | ((uint16_t)LabelAddress);
}

uint32_t Rex32Assembler::EncodeJ(uint8_t opcode, uint8_t rs1, uint8_t rd,
                                 int16_t LabelAddress) {
  if (opcode == 0x28) {
    return ((uint32_t)opcode << 26) | ((uint32_t)0 << 21) |
           ((uint32_t)0 << 16) | (uint16_t)(LabelAddress);
  } else if (opcode == 0x29) {
    return ((uint32_t)opcode << 26) | ((uint32_t)rd << 21) |
           ((uint32_t)0 << 16) | (uint16_t)(LabelAddress);
  } else if (opcode == 0x2A) {
    return ((uint32_t)opcode << 26) | ((uint32_t)rd << 21) |
           ((uint32_t)rs1 << 16) | (uint16_t)(LabelAddress);
  }
  return 0;
}

uint32_t Rex32Assembler::EncodeP(uint8_t opcode) {
  return ((uint32_t)opcode << 26);
}

int16_t Rex32Assembler::LabelEncode(std::string label) {

  if (auto it = labels.find(label); it != labels.end()) {
    uint32_t temp = it->second;
    int16_t actualAddress = temp - (currentAddress + 4);
    return actualAddress;
  } else {
    throw std::runtime_error("Label Does not exist!\n");
  }
}

std::string Rex32Assembler::cleanToken(std::string token) {
  size_t len = token.length();
  while (len > 0 && token[len - 1] == ']') {
    token[len - 1] = '\0';
    len--;
  }

  return token;
}

int Rex32Assembler::parseRegister(std::string reg) {
  if (reg == "str") {
    return 25;
  }

  if (reg.size() < 2 || reg[0] != 'r') {
    return -1;
  }

  return std::stoi(reg.substr(1));
}

bool Rex32Assembler::CheckLabel(std::string line) {
  int len = line.length();

  while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
                     line[len - 1] == ' ' || line[len - 1] == '\t')) {
    len--;
  }

  return (len > 0 && line[len - 1] == ':');
}

void Rex32Assembler::AddLabelToMap(std::string line) {
  size_t start = line.find_first_not_of(" \t\r\n");
  size_t end = line.find_last_not_of(" \t\r\n");
  if (start == std::string::npos) {
    return;
  }

  line = line.substr(start, end - start + 1);
  line.pop_back(); // Remove the trailing ':'
  labels[line] = currentAddress;
}

} // namespace Rex32
