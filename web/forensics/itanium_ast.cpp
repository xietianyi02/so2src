// A bounded, out-of-process adapter for the LLVM Itanium ABI parser shipped
// with ziglang. Only export structural data. No demangled text is compiled.
#include "demangle/ItaniumDemangle.h"
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace {
using namespace itanium_demangle;

// LLVM leaves the optional Itanium local-name discriminator to its caller.
// Retain the original ELF symbol as the key, including its discriminator.
const char *itanium_demangle::parse_discriminator(const char *first, const char *last) {
  const std::string_view input(first, last - first);
  auto digit = [](char c) { return '0' <= c && c <= '9'; };
  if (input.size() >= 2 && input[0] == '_' && digit(input[1])) return first + 2;
  if (input.substr(0, 2) == "__") {
    const auto end = input.find_first_not_of("0123456789", 2);
    if (end > 2 && end < input.size() && input[end] == '_') return first + end + 1;
  }
  return std::all_of(first, last, digit) ? last : first;
}

struct Arena {
  std::vector<std::unique_ptr<unsigned char[]>> blocks;
  void reset() { blocks.clear(); }
  void *allocate(size_t bytes) {
    if (blocks.size() > 16384 || bytes > 1024 * 1024) throw std::bad_alloc();
    blocks.emplace_back(new unsigned char[bytes]);
    return blocks.back().get();
  }
  template <class T, class... A> T *makeNode(A &&...args) {
    return new (allocate(sizeof(T))) T(std::forward<A>(args)...);
  }
  void *allocateNodeArray(size_t n) { return allocate(sizeof(Node *) * n); }
};

struct Encoder {
  std::ostringstream out;
  unsigned remaining = 4096;
  unsigned depth = 0;

  void value(std::string_view text) {
    for (unsigned char c : text)
      if (c < 32 || c > 126) throw 0;
    out << std::quoted(std::string(text));
  }
  template <class T, std::enable_if_t<std::is_enum_v<T> || std::is_integral_v<T>, int> = 0>
  void value(T n) { out << static_cast<long long>(n); }
  void value(NodeArray nodes) {
    out << '[';
    bool first = true;
    for (const auto *item : nodes) {
      if (!first) out << ',';
      first = false;
      value(item);
    }
    out << ']';
  }
  void value(const Node *item) {
    if (!item) { out << "null"; return; }
    if (!remaining-- || ++depth > 64 || out.tellp() > 262144) throw 0;
    static const char *const kinds[] = {
#define NODE(K) #K,
#include "demangle/ItaniumNodes.def"
    };
    out << "[\"" << kinds[item->getKind()] << '"';
    item->visit([&](const auto *node) {
      using Type = std::remove_cv_t<std::remove_reference_t<decltype(*node)>>;
      if constexpr (!std::is_same_v<Type, ForwardTemplateReference>) {
        node->match([&](auto... args) { ((out << ',', value(args)), ...); });
      }
    });
    out << ']';
    --depth;
  }
};
} // namespace

int main() {
  std::string input;
  while (std::getline(std::cin, input)) {
    try {
      ManglingParser<Arena> parser(input.data(), input.data() + input.size());
      Encoder encoder;
      encoder.value(parser.parse());
      std::cout << encoder.out.str() << '\n';
    } catch (...) {
      std::cout << "null\n";
    }
  }
}
