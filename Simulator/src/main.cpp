#include "CPU.hpp"

int main(int argc, char *argv[]) {

  if (argc < 2) {
    fprintf(stderr, "Usage: %s <program file>\n", argv[0]);
    return 1;
  }

  std::shared_ptr<Rex32::CPU> rex32CPU = std::make_shared<Rex32::CPU>();

  rex32CPU->getMemory()->LoadProgram(argv[1]);

  rex32CPU->getPipeline()->RunPipeline(rex32CPU->getPC(), rex32CPU->getHalt(),
                                       rex32CPU->getMemory());
  return 0;
}