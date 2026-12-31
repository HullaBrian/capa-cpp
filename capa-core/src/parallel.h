// Running independent work items on several threads.
#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <exception>
#include <mutex>
#include <system_error>
#include <thread>
#include <vector>

namespace capa {

// Calls fn(i) once for every i below `count`, on up to `max_workers` threads including the
// calling one. Items start in order but finish in any order, so a caller that needs ordered
// results writes them to slot i and reads the slots afterwards. The first exception stops
// further items from starting and is rethrown here once every thread has finished.
template <class Fn>
void parallel_for(std::size_t count, const Fn& fn, std::size_t max_workers = 32) {
    const std::size_t hardware = std::max(1u, std::thread::hardware_concurrency());
    const std::size_t workers = std::min({count, hardware, std::max<std::size_t>(1, max_workers)});

    std::atomic<std::size_t> next{0};
    std::atomic<bool> stop{false};
    std::exception_ptr error;
    std::mutex error_mutex;

    auto work = [&] {
        try {
            for (std::size_t i = next++; i < count && !stop; i = next++) fn(i);
        } catch (...) {
            std::lock_guard<std::mutex> guard(error_mutex);
            if (!error) error = std::current_exception();
            stop = true;
        }
    };

    std::vector<std::jthread> threads;
    if (workers > 1) {
        threads.reserve(workers - 1);
        try {
            while (threads.size() + 1 < workers) threads.emplace_back(work);
        } catch (const std::system_error&) {
            // The machine is out of threads; the ones that did start share the work.
        }
    }
    work();
    threads.clear();  // joins
    if (error) std::rethrow_exception(error);
}

}  // namespace capa
