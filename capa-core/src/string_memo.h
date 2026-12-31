// A cache of what is known about each distinct string, shared by the matcher's threads.
//
// A trace passes the same few thousand strings to its APIs over and over, and a string can
// be tested against hundreds of patterns, so each answer is worked out once.
#pragma once

#include <array>
#include <cstddef>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "feature.h"

namespace capa {

template <class Value>
class StringMemo {
public:
    // The value for the string feature `f`, from compute() the first time. The reference
    // stays valid for the life of the memo. Two threads may both compute a new string's
    // value; the first one stored is the one both get.
    template <class Compute>
    const Value& get(const Feature& f, const Compute& compute) {
        const std::size_t hash = f.hash();
        Shard& shard = shards_[(hash >> 7) % shards_.size()];
        {
            std::shared_lock<std::shared_mutex> lock(shard.mutex);
            auto it = shard.values.find(View{f.s, hash});
            if (it != shard.values.end()) return it->second;
        }
        Value value = compute();
        std::unique_lock<std::shared_mutex> lock(shard.mutex);
        return shard.values.try_emplace(Key{f.s, hash}, std::move(value)).first->second;
    }

private:
    struct View {
        std::string_view s;
        std::size_t hash;
    };
    struct Key {
        std::string s;
        std::size_t hash;
        operator View() const { return {s, hash}; }
    };
    struct Hash {
        using is_transparent = void;
        std::size_t operator()(const View& v) const { return v.hash; }
    };
    struct Equal {
        using is_transparent = void;
        bool operator()(const View& a, const View& b) const { return a.s == b.s; }
    };
    struct Shard {
        std::shared_mutex mutex;
        std::unordered_map<Key, Value, Hash, Equal> values;
    };
    std::array<Shard, 64> shards_;
};

}  // namespace capa
