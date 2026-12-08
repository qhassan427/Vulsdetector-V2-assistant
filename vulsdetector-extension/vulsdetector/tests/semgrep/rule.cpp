#include <cstdlib>
#include <cstdint>
void bad1(int a, int b) {
  // ruleid: vulsdetector-separated-allocation-multiplication
  std::size_t total = a * b;
  std::malloc(total);
}
void bad2(int a, int b) {
  // ruleid: vulsdetector-separated-allocation-multiplication
  std::size_t total = a * b;
  void* p = static_cast<uint8_t*>(std::malloc(total));
}
void bad3(int a, int b) {
  // ruleid: vulsdetector-separated-allocation-multiplication
  auto total = a * b;
  ::malloc(total);
}
void bad4(int a, int b) {
  // ruleid: vulsdetector-separated-allocation-multiplication
  void* p = malloc(a * b);
}
void good1(int a, int b) {
  if (a > SIZE_MAX / b) {
      return;
  }
  std::size_t total = a * b;
  std::malloc(total);
}
