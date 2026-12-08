#pragma once

#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace hybrid_ids {

struct FlowRecord {
    double ts{0.0};
    std::string orig_h;
    int orig_p{0};
    std::string resp_h;
    int resp_p{0};
    std::string proto;
    double duration{0.0};
    double orig_bytes{0.0};
    double resp_bytes{0.0};
    std::string conn_state;
    double missed_bytes{0.0};
    int orig_pkts{0};
    int orig_ip_bytes{0};
    int resp_pkts{0};
    int resp_ip_bytes{0};
    int is_anomaly{0};
    std::string detailed_label;
};

class CsvFlowReader {
public:
    explicit CsvFlowReader(const std::string& path) : ifs_(path) {
        if (!ifs_) {
            throw std::runtime_error("Cannot open stream CSV: " + path);
        }
        // Skip header row
        std::string header;
        std::getline(ifs_, header);
    }

    bool next(FlowRecord& rec) {
        std::string line;
        while (std::getline(ifs_, line)) {
            if (line.empty()) continue;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return parse_line(line, rec);
        }
        return false;
    }

private:
    static bool parse_line(const std::string& line, FlowRecord& rec) {
        size_t start = 0;
        int col = 0;
        while (start <= line.size()) {
            size_t comma = line.find(',', start);
            size_t len = (comma == std::string::npos) ? (line.size() - start) : (comma - start);
            std::string field = line.substr(start, len);

            switch (col) {
                case 0: rec.ts = std::strtod(field.c_str(), nullptr); break;
                case 1: rec.orig_h = std::move(field); break;
                case 2: rec.orig_p = std::atoi(field.c_str()); break;
                case 3: rec.resp_h = std::move(field); break;
                case 4: rec.resp_p = std::atoi(field.c_str()); break;
                case 5: rec.proto = std::move(field); break;
                case 6: rec.duration = std::strtod(field.c_str(), nullptr); break;
                case 7: rec.orig_bytes = std::strtod(field.c_str(), nullptr); break;
                case 8: rec.resp_bytes = std::strtod(field.c_str(), nullptr); break;
                case 9: rec.conn_state = std::move(field); break;
                case 10: rec.missed_bytes = std::strtod(field.c_str(), nullptr); break;
                case 11: rec.orig_pkts = std::atoi(field.c_str()); break;
                case 12: rec.orig_ip_bytes = std::atoi(field.c_str()); break;
                case 13: rec.resp_pkts = std::atoi(field.c_str()); break;
                case 14: rec.resp_ip_bytes = std::atoi(field.c_str()); break;
                case 15: rec.is_anomaly = std::atoi(field.c_str()); break;
                case 16: rec.detailed_label = std::move(field); break;
                default: break;
            }
            ++col;
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
        return col >= 16;
    }

    std::ifstream ifs_;
};

} // namespace hybrid_ids
