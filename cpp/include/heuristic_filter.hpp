#pragma once

#include <string>
#include <unordered_set>

#include "feature_extractor.hpp"
#include "flow_record.hpp"
#include "simple_json.hpp"

namespace hybrid_ids {

enum class HeuristicDecision {
    PASS,
    SUSPICIOUS,
    MALICIOUS_CERTAIN
};

struct HeuristicResult {
    HeuristicDecision decision{HeuristicDecision::PASS};
    std::string rule_id{"NONE"};
    double score{0.0};
};

class HeuristicFilter {
public:
    void load_config(const std::string& config_json_path) {
        JsonValue root = SimpleJsonParser::parse_file(config_json_path);

        const auto& ps = root.at("portscan");
        scan_states_.clear();
        for (const auto& st : ps.at("scan_states").as_array()) {
            scan_states_.insert(st.as_string());
        }
        ps_max_orig_bytes_ = ps.at("max_orig_bytes").as_double();
        ps_max_resp_bytes_ = ps.at("max_resp_bytes").as_double();
        ps_min_unique_ports_ = ps.at("min_unique_dst_ports").as_int();
        ps_min_unique_ips_ = ps.at("min_unique_dst_ips").as_int();
        ps_min_s0_ratio_ = ps.at("min_s0_rej_ratio").as_double();
        ps_min_win_flows_ = ps.at("min_win_flows").as_int();

        const auto& dd = root.at("ddos");
        dd_high_flows_ = dd.at("high_win_flow_count").as_int();
        dd_low_flows_ = dd.at("low_win_flow_count").as_int();
        dd_min_pkts_ratio_ = dd.at("min_pkts_ratio").as_double();
        dd_high_orig_bytes_ = dd.at("high_orig_bytes_no_resp").as_double();
        dd_max_iat_ = dd.at("max_iat_sec").as_double();

        const auto& cc = root.at("cc_beaconing");
        cc_min_flows_ = cc.at("min_win_flow_count").as_int();
        cc_max_orig_bytes_ = cc.at("max_orig_bytes").as_double();
        cc_max_iat_std_ = cc.at("max_iat_std").as_double();
        cc_exclude_dns_ = cc.at("exclude_dns").as_bool();
        cc_exclude_dhcp_ = cc.at("exclude_dhcp").as_bool();
    }

    HeuristicResult check_portscan(const FlowRecord& flow, const ExtractedFeatures& feat) const {
        if (scan_states_.count(flow.conn_state) > 0 &&
            flow.orig_bytes < ps_max_orig_bytes_ &&
            flow.resp_bytes <= ps_max_resp_bytes_) {
            bool scale_hit =
                (feat.win_unique_dst_ports >= ps_min_unique_ports_) ||
                (feat.win_unique_dst_ips >= ps_min_unique_ips_) ||
                (feat.win_flow_count >= ps_min_win_flows_ && feat.win_s0_rej_ratio >= ps_min_s0_ratio_);
            if (scale_hit) {
                return {HeuristicDecision::MALICIOUS_CERTAIN, "H1_PORTSCAN", 1.0};
            }
        }
        return {};
    }

    HeuristicResult check_ddos(const FlowRecord& flow, const ExtractedFeatures& feat) const {
        if (feat.win_flow_count >= dd_high_flows_ &&
            (feat.pkts_ratio >= dd_min_pkts_ratio_ || flow.resp_pkts == 0)) {
            return {HeuristicDecision::MALICIOUS_CERTAIN, "H2_DDOS_FLOOD", 1.0};
        }
        if ((flow.orig_bytes > dd_high_orig_bytes_ && flow.resp_bytes == 0.0) ||
            (feat.win_flow_count >= dd_low_flows_ && feat.ip_evol_iat < dd_max_iat_)) {
            return {HeuristicDecision::SUSPICIOUS, "H2_DDOS_SUSP", 0.65};
        }
        return {};
    }

    HeuristicResult check_cc_beaconing(const FlowRecord& flow, const ExtractedFeatures& feat) const {
        if ((cc_exclude_dns_ && feat.is_dns) || (cc_exclude_dhcp_ && feat.is_dhcp)) {
            return {};
        }
        if (feat.win_flow_count >= cc_min_flows_ &&
            flow.orig_bytes < cc_max_orig_bytes_ &&
            feat.ip_iat_std >= 0.0 && feat.ip_iat_std < cc_max_iat_std_) {
            return {HeuristicDecision::SUSPICIOUS, "H3_CC_BEACON", 0.60};
        }
        return {};
    }

    HeuristicResult evaluate(const FlowRecord& flow, const ExtractedFeatures& feat) const {
        auto r1 = check_portscan(flow, feat);
        if (r1.decision == HeuristicDecision::MALICIOUS_CERTAIN) return r1;

        auto r2 = check_ddos(flow, feat);
        if (r2.decision == HeuristicDecision::MALICIOUS_CERTAIN) return r2;

        auto r3 = check_cc_beaconing(flow, feat);
        if (r2.decision == HeuristicDecision::SUSPICIOUS) return r2;
        if (r3.decision == HeuristicDecision::SUSPICIOUS) return r3;
        return {};
    }

private:
    std::unordered_set<std::string> scan_states_{"S0", "REJ", "RSTR", "RSTOS0"};
    double ps_max_orig_bytes_{100.0};
    double ps_max_resp_bytes_{0.0};
    int ps_min_unique_ports_{5};
    int ps_min_unique_ips_{5};
    double ps_min_s0_ratio_{0.8};
    int ps_min_win_flows_{3};

    int dd_high_flows_{50};
    int dd_low_flows_{15};
    double dd_min_pkts_ratio_{5.0};
    double dd_high_orig_bytes_{5000.0};
    double dd_max_iat_{0.05};

    int cc_min_flows_{4};
    double cc_max_orig_bytes_{1000.0};
    double cc_max_iat_std_{1.5};
    bool cc_exclude_dns_{true};
    bool cc_exclude_dhcp_{true};
};

} // namespace hybrid_ids
