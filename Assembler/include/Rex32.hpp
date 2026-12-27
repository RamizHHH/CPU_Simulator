#pragma once

#include <fstream>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace Rex32 {

class Rex32Assembler {

public:
  Rex32Assembler(std::ifstream &input) : Input(input) {};
  std::vector<uint32_t> ReadInput();

  uint32_t AssembleLine(std::string line);

  bool CheckLabel(std::string line);

  void AddLabelToMap(std::string line);

  uint32_t checkInstr(std::vector<std::string> tokens);

  int parseRegister(std::string reg);

  std::string cleanToken(std::string);

  int16_t LabelEncode(std::string label);

  uint32_t EncodeR(uint8_t opcode, int rd, int rs1, int rs2);
  uint32_t EncodeI(uint8_t opcode, uint8_t rd, uint8_t rs1, int16_t imm);
  uint32_t EncodeS(uint8_t opcode, uint8_t rs2, uint8_t rs1, int16_t imm);
  uint32_t EncodeB(uint8_t opcode, uint8_t rs2, uint8_t rs1,
                   int16_t LabelAddress);
  uint32_t EncodeJ(uint8_t opcode, uint8_t rs1, uint8_t rd,
                   int16_t LabelAddress);
  uint32_t EncodeP(uint8_t opcode);

private:
  std::ifstream &Input;
  std::unordered_map<std::string, uint32_t> labels;
  int currentAddress;
};
} // namespace Rex32
