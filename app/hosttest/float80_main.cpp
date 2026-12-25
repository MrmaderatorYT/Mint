// The 80-bit arithmetic of the interpreter, one operation for each line of the standard input:
//   operation a [b]
// with numbers of ten bytes as hexadecimal digits. float80_test.py knows the exact results.
#include <iostream>
#include <sstream>
#include <string>

#include "mint/interp/float80.h"

using namespace mint;
namespace {
float80::Bits number(std::string text) {
    if (text.size() < 20) text.insert(0, 20 - text.size(), '0');
    return float80::Bits{std::stoull(text.substr(0, 4), nullptr, 16)} << 64 | std::stoull(text.substr(4), nullptr, 16);
}
std::string digits(float80::Bits value) {
    std::string text;
    for (int at = 76; at >= 0; at -= 4) text += "0123456789abcdef"[static_cast<unsigned>(value >> at) & 15];
    return text;
}
}  // namespace

int main() {
    for (std::string line; std::getline(std::cin, line);) {
        std::istringstream fields(line);
        std::string operation, first, second = "0";
        fields >> operation >> first >> second;
        const auto a = number(first), b = number(second);
        u64 integer = 0;
        if (operation == "add") std::cout << digits(float80::add(a, b));
        else if (operation == "multiply") std::cout << digits(float80::multiply(a, b));
        else if (operation == "divide") std::cout << digits(float80::divide(a, b));
        else if (operation == "root") std::cout << digits(float80::squareRoot(a));
        else if (operation == "round") std::cout << digits(float80::round(a, static_cast<unsigned>(b)));
        else if (operation == "double") std::cout << digits(float80::toDouble(a));
        else if (operation == "float") std::cout << digits(float80::toFloat(a));
        else if (operation == "from_double") std::cout << digits(float80::fromDouble(static_cast<u64>(a)));
        else if (operation == "from_float") std::cout << digits(float80::fromFloat(static_cast<u32>(a)));
        else if (operation == "from_integer") std::cout << digits(float80::fromInteger(static_cast<i64>(a)));
        else if (operation == "integer") std::cout << (float80::toInteger(a, static_cast<unsigned>(b), &integer) ? digits(integer) : "none");
        else if (operation == "order") std::cout << (float80::less(a, b) ? "less" : float80::equal(a, b) ? "equal" : float80::less(b, a) ? "greater" : "unordered");
        else return 2;
        std::cout << '\n';
    }
    return 0;
}
