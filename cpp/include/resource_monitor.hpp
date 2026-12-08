#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <mutex>
#include <numeric>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#else
#include <unistd.h>
#endif

namespace hybrid_ids {

struct ResourceStats {
    double avg_ram_mb{0.0};
    double peak_ram_mb{0.0};
    double avg_cpu_pct{0.0};
    double peak_cpu_pct{0.0};
    size_t samples{0};
};

class ResourceMonitor {
public:
    explicit ResourceMonitor(int interval_ms = 100) : interval_ms_(interval_ms) {}

    ~ResourceMonitor() {
        if (running_.load()) {
            stop();
        }
    }

    void start() {
        ram_samples_.clear();
        cpu_samples_.clear();
        running_.store(true);
        worker_ = std::thread(&ResourceMonitor::loop, this);
    }

    ResourceStats stop() {
        running_.store(false);
        if (worker_.joinable()) {
            worker_.join();
        }
        std::lock_guard<std::mutex> lock(mtx_);
        if (ram_samples_.empty()) {
            ram_samples_.push_back(read_rss_mb());
            cpu_samples_.push_back(0.0);
        }
        ResourceStats st;
        st.samples = ram_samples_.size();
        st.avg_ram_mb = std::accumulate(ram_samples_.begin(), ram_samples_.end(), 0.0) / st.samples;
        st.peak_ram_mb = *std::max_element(ram_samples_.begin(), ram_samples_.end());
        st.avg_cpu_pct = std::accumulate(cpu_samples_.begin(), cpu_samples_.end(), 0.0) / st.samples;
        st.peak_cpu_pct = *std::max_element(cpu_samples_.begin(), cpu_samples_.end());
        return st;
    }

private:
    static double read_rss_mb() {
#ifdef _WIN32
        PROCESS_MEMORY_COUNTERS pmc{};
        if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
            return static_cast<double>(pmc.WorkingSetSize) / (1024.0 * 1024.0);
        }
        return 0.0;
#else
        std::ifstream ifs("/proc/self/status");
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.rfind("VmRSS:", 0) == 0) {
                std::istringstream iss(line.substr(6));
                double kb = 0.0;
                iss >> kb;
                return kb / 1024.0;
            }
        }
        return 0.0;
#endif
    }

    static double read_proc_cpu_sec() {
#ifdef _WIN32
        FILETIME creation{}, exit{}, kernel{}, user{};
        if (GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user)) {
            ULARGE_INTEGER k{}, u{};
            k.LowPart = kernel.dwLowDateTime;
            k.HighPart = kernel.dwHighDateTime;
            u.LowPart = user.dwLowDateTime;
            u.HighPart = user.dwHighDateTime;
            return static_cast<double>(k.QuadPart + u.QuadPart) * 1e-7;
        }
        return 0.0;
#else
        std::ifstream ifs("/proc/self/stat");
        std::string line;
        std::getline(ifs, line);
        size_t rparen = line.rfind(')');
        if (rparen == std::string::npos) return 0.0;
        std::istringstream iss(line.substr(rparen + 2));
        std::string tok;
        long utime = 0, stime = 0;
        for (int i = 3; i <= 15; ++i) {
            iss >> tok;
            if (i == 14) utime = std::stol(tok);
            if (i == 15) stime = std::stol(tok);
        }
        double ticks = static_cast<double>(sysconf(_SC_CLK_TCK));
        return static_cast<double>(utime + stime) / ticks;
#endif
    }

    void loop() {
        auto prev_wall = std::chrono::steady_clock::now();
        double prev_cpu = read_proc_cpu_sec();
        while (running_.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms_));
            auto now_wall = std::chrono::steady_clock::now();
            double now_cpu = read_proc_cpu_sec();
            double wall_s = std::chrono::duration<double>(now_wall - prev_wall).count();
            double cpu_pct = (wall_s > 0.0) ? ((now_cpu - prev_cpu) / wall_s * 100.0) : 0.0;
            double rss = read_rss_mb();

            {
                std::lock_guard<std::mutex> lock(mtx_);
                ram_samples_.push_back(rss);
                cpu_samples_.push_back(std::max(0.0, cpu_pct));
            }
            prev_wall = now_wall;
            prev_cpu = now_cpu;
        }
    }

    int interval_ms_;
    std::atomic<bool> running_{false};
    std::thread worker_;
    std::mutex mtx_;
    std::vector<double> ram_samples_;
    std::vector<double> cpu_samples_;
};

} // namespace hybrid_ids
