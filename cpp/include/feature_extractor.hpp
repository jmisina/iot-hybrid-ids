#pragma once

#include <array>
#include <cmath>
#include <deque>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "flow_record.hpp"
#include "simple_json.hpp"

namespace hybrid_ids {

constexpr size_t NUM_FEATURES = 34;

struct ExtractedFeatures {
    double bytes_ratio{1.0};
    double pkts_ratio{1.0};
    int win_flow_count{0};
    int win_unique_dst_ports{0};
    int win_unique_dst_ips{0};
    double win_s0_rej_ratio{0.0};
    double ip_evol_iat{0.0};
    double ip_iat_std{-1.0};
    bool is_dns{false};
    bool is_dhcp{false};
    std::array<double, NUM_FEATURES> raw_vector{};
};

class FeatureExtractor {
public:
    explicit FeatureExtractor(double window_sec = 15.0) : window_sec_(window_sec) {
        mean_.fill(0.0);
        scale_.fill(1.0);
    }

    void load_scaler(const std::string& scaler_json_path) {
        JsonValue root = SimpleJsonParser::parse_file(scaler_json_path);
        const auto& m_arr = root.at("mean").as_array();
        const auto& s_arr = root.at("scale").as_array();
        for (size_t i = 0; i < NUM_FEATURES && i < m_arr.size(); ++i) {
            mean_[i] = m_arr[i].as_double();
            scale_[i] = s_arr[i].as_double();
        }
        log1p_indices_.clear();
        for (const auto& v : root.at("log1p_indices").as_array()) {
            log1p_indices_.push_back(static_cast<size_t>(v.as_int()));
        }
        has_scaler_ = true;
    }

    void reset() {
        win_state_.clear();
        last_ts_.clear();
        pair_last_ts_.clear();
        pair_iats_.clear();
    }

    ExtractedFeatures extract(const FlowRecord& flow) {
        auto& st = win_state_[flow.orig_h];
        double cutoff = flow.ts - window_sec_;
        while (!st.q.empty() && st.q.front().ts < cutoff) {
            const auto& old = st.q.front();
            auto pit = st.port_counts.find(old.resp_p);
            if (pit != st.port_counts.end() && --(pit->second) == 0) {
                st.port_counts.erase(pit);
            }
            auto iit = st.ip_counts.find(old.resp_h);
            if (iit != st.ip_counts.end() && --(iit->second) == 0) {
                st.ip_counts.erase(iit);
            }
            if (old.is_scan) --st.scan_count;
            st.q.pop_front();
        }
        bool is_scan = (flow.conn_state == "S0" || flow.conn_state == "REJ" ||
                        flow.conn_state == "RSTR" || flow.conn_state == "RSTOS0");
        st.q.push_back(WinEntry{flow.ts, flow.resp_h, flow.resp_p, is_scan});
        ++st.port_counts[flow.resp_p];
        ++st.ip_counts[flow.resp_h];
        if (is_scan) ++st.scan_count;

        int win_count = static_cast<int>(st.q.size());
        int unique_ports = static_cast<int>(st.port_counts.size());
        int unique_ips = static_cast<int>(st.ip_counts.size());
        double s0_ratio = (win_count > 0) ? (static_cast<double>(st.scan_count) / win_count) : 0.0;

        double iat = 0.0;
        auto it_ts = last_ts_.find(flow.orig_h);
        if (it_ts != last_ts_.end()) {
            iat = std::max(0.0, flow.ts - it_ts->second);
        }
        last_ts_[flow.orig_h] = flow.ts;

        std::string pair_key = flow.orig_h + "|" + flow.resp_h + "|" + std::to_string(flow.resp_p);
        auto it_pair = pair_last_ts_.find(pair_key);
        auto& iats = pair_iats_[pair_key];
        if (it_pair != pair_last_ts_.end()) {
            iats.push_back(std::max(0.0, flow.ts - it_pair->second));
            if (iats.size() > 16) iats.pop_front();
        }
        pair_last_ts_[pair_key] = flow.ts;

        double iat_std = -1.0;
        if (iats.size() >= 2) {
            double mean_v = 0.0;
            for (double v : iats) mean_v += v;
            mean_v /= static_cast<double>(iats.size());
            double var_v = 0.0;
            for (double v : iats) {
                double d = v - mean_v;
                var_v += d * d;
            }
            iat_std = std::sqrt(var_v / static_cast<double>(iats.size()));
        }

        double bytes_ratio = (flow.orig_bytes + 1.0) / (flow.resp_bytes + 1.0);
        double pkts_ratio = (flow.orig_pkts + 1.0) / (flow.resp_pkts + 1.0);
        bool is_dns = (flow.resp_p == 53);
        bool is_dhcp = (flow.resp_p == 67 || flow.resp_p == 68);

        ExtractedFeatures ef;
        ef.bytes_ratio = bytes_ratio;
        ef.pkts_ratio = pkts_ratio;
        ef.win_flow_count = win_count;
        ef.win_unique_dst_ports = unique_ports;
        ef.win_unique_dst_ips = unique_ips;
        ef.win_s0_rej_ratio = s0_ratio;
        ef.ip_evol_iat = iat;
        ef.ip_iat_std = iat_std;
        ef.is_dns = is_dns;
        ef.is_dhcp = is_dhcp;

        auto& r = ef.raw_vector;
        r[0] = flow.duration;
        r[1] = flow.orig_bytes;
        r[2] = flow.resp_bytes;
        r[3] = flow.missed_bytes;
        r[4] = static_cast<double>(flow.orig_pkts);
        r[5] = static_cast<double>(flow.orig_ip_bytes);
        r[6] = static_cast<double>(flow.resp_pkts);
        r[7] = static_cast<double>(flow.resp_ip_bytes);
        r[8] = bytes_ratio;
        r[9] = pkts_ratio;
        r[10] = static_cast<double>(win_count);
        r[11] = static_cast<double>(ef.win_unique_dst_ports);
        r[12] = static_cast<double>(ef.win_unique_dst_ips);
        r[13] = s0_ratio;
        r[14] = iat;
        r[15] = iat_std;
        r[16] = (flow.resp_p == 1883 || flow.resp_p == 8883) ? 1.0 : 0.0;
        r[17] = (flow.resp_p == 80 || flow.resp_p == 8080) ? 1.0 : 0.0;
        r[18] = (flow.resp_p == 443) ? 1.0 : 0.0;
        r[19] = is_dns ? 1.0 : 0.0;
        r[20] = (flow.resp_p == 22) ? 1.0 : 0.0;
        r[21] = (flow.resp_p == 23) ? 1.0 : 0.0;
        r[22] = is_dhcp ? 1.0 : 0.0;
        r[23] = (flow.proto == "tcp") ? 1.0 : 0.0;
        r[24] = (flow.proto == "udp") ? 1.0 : 0.0;
        r[25] = (flow.proto == "icmp") ? 1.0 : 0.0;
        r[26] = (flow.conn_state == "SF") ? 1.0 : 0.0;
        r[27] = (flow.conn_state == "S0") ? 1.0 : 0.0;
        r[28] = (flow.conn_state == "REJ") ? 1.0 : 0.0;
        r[29] = (flow.conn_state == "RSTO") ? 1.0 : 0.0;
        r[30] = (flow.conn_state == "RSTR") ? 1.0 : 0.0;
        r[31] = (flow.conn_state == "RSTOS0") ? 1.0 : 0.0;
        r[32] = (flow.conn_state == "S1") ? 1.0 : 0.0;
        r[33] = (r[26] + r[27] + r[28] + r[29] + r[30] + r[31] + r[32] == 0.0) ? 1.0 : 0.0;

        return ef;
    }

    std::array<double, NUM_FEATURES> scale_vector(const std::array<double, NUM_FEATURES>& raw) const {
        std::array<double, NUM_FEATURES> out = raw;
        for (size_t idx : log1p_indices_) {
            double v = out[idx];
            out[idx] = (v > 0.0) ? std::log1p(v) : 0.0;
        }
        if (has_scaler_) {
            for (size_t i = 0; i < NUM_FEATURES; ++i) {
                out[i] = (out[i] - mean_[i]) / scale_[i];
            }
        }
        return out;
    }

private:
    struct WinEntry {
        double ts;
        std::string resp_h;
        int resp_p;
        bool is_scan;
    };

    struct WinState {
        std::deque<WinEntry> q;
        std::unordered_map<int, int> port_counts;
        std::unordered_map<std::string, int> ip_counts;
        int scan_count{0};
    };

    double window_sec_;
    bool has_scaler_{false};
    std::vector<size_t> log1p_indices_{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    std::array<double, NUM_FEATURES> mean_{};
    std::array<double, NUM_FEATURES> scale_{};

    std::unordered_map<std::string, WinState> win_state_;
    std::unordered_map<std::string, double> last_ts_;
    std::unordered_map<std::string, double> pair_last_ts_;
    std::unordered_map<std::string, std::deque<double>> pair_iats_;
};

} // namespace hybrid_ids
