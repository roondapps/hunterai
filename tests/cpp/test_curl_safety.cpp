#include <cassert>
#include <cstddef>
#include <limits>
#include <string>
#include <vector>

#include "../../tools/curl_safety.hpp"

int main() {
    using hunterai::ResponseBuffer;
    using hunterai::bounded_write_callback;
    constexpr std::size_t cap = hunterai::kMaxResponseBytes;

    ResponseBuffer exact;
    std::vector<char> payload(cap, 'x');
    const auto accepted = bounded_write_callback(
        payload.data(), 1, payload.size(), &exact);
    assert(accepted == cap);
    assert(exact.body.size() == cap);
    assert(!exact.limit_exceeded);

    ResponseBuffer overflow;
    std::vector<char> too_large(cap + 1, 'y');
    const auto rejected = bounded_write_callback(
        too_large.data(), 1, too_large.size(), &overflow);
    assert(rejected == 0);
    assert(overflow.body.empty());
    assert(overflow.limit_exceeded);

    ResponseBuffer incremental;
    std::vector<char> first(cap - 4, 'a');
    std::vector<char> second(5, 'b');
    assert(bounded_write_callback(first.data(), 1, first.size(),
                                  &incremental) == first.size());
    assert(bounded_write_callback(second.data(), 1, second.size(),
                                  &incremental) == 0);
    assert(incremental.body.size() == cap - 4);
    assert(incremental.limit_exceeded);

    ResponseBuffer multiplication_overflow;
    char byte = 'z';
    assert(bounded_write_callback(
        &byte, std::numeric_limits<std::size_t>::max(), 2,
        &multiplication_overflow) == 0);
    assert(multiplication_overflow.body.empty());
    assert(!multiplication_overflow.limit_exceeded);

    ResponseBuffer empty;
    assert(bounded_write_callback(nullptr, 0, 10, &empty) == 0);
    assert(empty.body.empty());
    assert(!empty.limit_exceeded);
    return 0;
}
