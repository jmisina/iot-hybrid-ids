#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "feature_extractor.hpp"
#include "flow_record.hpp"
#include "heuristic_filter.hpp"
#include "knncad_detector.hpp"
#include "resource_monitor.hpp"

namespace hybrid_ids {

struct FlowDecision {
    int is_anomaly_pred{0};
    double score{0.0};
    bool handled_by_tier1{false};
    std::string rule_id{"NONE"};
};

struct BenchmarkReport {
    std::string mode;
    std::string input_file;
    uint64_t total_flows{0};
    double elapsed_sec{0.0};
    double throughput{0.0};
    uint64_t tier1_handled{0};
    uint64_t tier2_handled{0};
    double tier1_offload_pct{0.0};
    uint64_t tn{0}, fp{0}, fn{0}, tp{0};
    double accuracy{0.0};
    double precision_mal{0.0};
    double recall_mal{0.0};
    double f1_mal{0.0};
    double f1_ben{0.0};
    double macro_f1{0.0};
    double weighted_f1{0.0};
    double mean_us{0.0};
    double p50_us{0.0};
    double p95_us{0.0};
    double p99_us{0.0};
    ResourceStats resources{};
    std::map<std::string, uint64_t> rule_triggers;
};

class HybridPipeline {
public:
    HybridPipeline(FeatureExtractor& extractor,
                   const HeuristicFilter& heuristics,
                   const KnnCadDetector& knncad,
                   std::string mode = "cascade",
                   double w_h = 0.4,
                   double w_thresh = 0.5)
        : extractor_(extractor),
          heuristics_(heuristics),
          knncad_(knncad),
          mode_(std::move(mode)),
          w_h_(w_h),
          w_thresh_(w_thresh) {}

    FlowDecision process_flow(const FlowRecord& flow) {
        ExtractedFeatures feat = extractor_.extract(flow);

        if (mode_ == "heuristic") {
            auto h = heuristics_.evaluate(flow, feat);
            int pred = (h.decision != HeuristicDecision::PASS) ? 1 : 0;
            return {pred, h.score, true, h.rule_id};
        }

        if (mode_ == "knncad") {
            auto x_s = extractor_.scale_vector(feat.raw_vector);
            auto k = knncad_.score(x_s);
            int pred = (k.p_value < knncad_.epsilon_pass()) ? 1 : 0;
            return {pred, k.anomaly_score, false, "KNNCAD"};
        }

        if (mode_ == "cascade") {
            auto h = heuristics_.evaluate(flow, feat);
            if (h.decision == HeuristicDecision::MALICIOUS_CERTAIN) {
                return {1, h.score, true, h.rule_id};
            }
            auto x_s = extractor_.scale_vector(feat.raw_vector);
            auto k = knncad_.score(x_s);
            double eps = (h.decision == HeuristicDecision::SUSPICIOUS)
                             ? knncad_.epsilon_suspicious()
                             : knncad_.epsilon_pass();
            int pred = (k.p_value < eps) ? 1 : 0;
            std::string tag = (h.decision == HeuristicDecision::SUSPICIOUS)
                                  ? (h.rule_id + "+KNNCAD")
                                  : "KNNCAD";
            return {pred, k.anomaly_score, false, tag};
        }

        // weighted mode
        auto h = heuristics_.evaluate(flow, feat);
        auto x_s = extractor_.scale_vector(feat.raw_vector);
        auto k = knncad_.score(x_s);
        double fused = w_h_ * h.score + (1.0 - w_h_) * k.anomaly_score;
        int pred = (fused >= w_thresh_) ? 1 : 0;
        return {pred, fused, false, h.rule_id + "+KNNCAD"};
    }

    BenchmarkReport run_csv(const std::string& csv_path, uint64_t max_flows = 0) {
        extractor_.reset();
        CsvFlowReader reader(csv_path);
        ResourceMonitor monitor(100);

        BenchmarkReport rep;
        rep.mode = mode_;
        rep.input_file = csv_path;

        std::vector<double> lat_us;
        lat_us.reserve(100000);

        monitor.start();
        auto t_start = std::chrono::steady_clock::now();

        FlowRecord flow;
        while (reader.next(flow)) {
            auto t0 = std::chrono::steady_clock::now();
            FlowDecision dec = process_flow(flow);
            auto t1 = std::chrono::steady_clock::now();

            double dt_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
            if (rep.total_flows < 200000 || (rep.total_flows % 10 == 0)) {
                lat_us.push_back(dt_us);
            }

            ++rep.total_flows;
            if (dec.handled_by_tier1) {
                ++rep.tier1_handled;
            } else {
                ++rep.tier2_handled;
            }
            ++rep.rule_triggers[dec.rule_id];

            if (flow.is_anomaly == 1 && dec.is_anomaly_pred == 1) ++rep.tp;
            else if (flow.is_anomaly == 0 && dec.is_anomaly_pred == 0) ++rep.tn;
            else if (flow.is_anomaly == 0 && dec.is_anomaly_pred == 1) ++rep.fp;
            else ++rep.fn;

            if (max_flows > 0 && rep.total_flows >= max_flows) break;
        }

        auto t_end = std::chrono::steady_clock::now();
        rep.elapsed_sec = std::chrono::duration<double>(t_end - t_start).count();
        rep.resources = monitor.stop();

        if (rep.total_flows > 0) {
            double total = static_cast<double>(rep.total_flows);
            rep.throughput = (rep.elapsed_sec > 0.0) ? (total / rep.elapsed_sec) : 0.0;
            rep.tier1_offload_pct = static_cast<double>(rep.tier1_handled) / total * 100.0;
            rep.accuracy = static_cast<double>(rep.tp + rep.tn) / total;
            rep.precision_mal = (rep.tp + rep.fp > 0) ? (static_cast<double>(rep.tp) / (rep.tp + rep.fp)) : 0.0;
            rep.recall_mal = (rep.tp + rep.fn > 0) ? (static_cast<double>(rep.tp) / (rep.tp + rep.fn)) : 0.0;
            rep.f1_mal = (rep.precision_mal + rep.recall_mal > 0.0)
                             ? (2.0 * rep.precision_mal * rep.recall_mal / (rep.precision_mal + rep.recall_mal))
                             : 0.0;
            double prec0 = (rep.tn + rep.fn > 0) ? (static_cast<double>(rep.tn) / (rep.tn + rep.fn)) : 0.0;
            double rec0 = (rep.tn + rep.fp > 0) ? (static_cast<double>(rep.tn) / (rep.tn + rep.fp)) : 0.0;
            rep.f1_ben = (prec0 + rec0 > 0.0) ? (2.0 * prec0 * rec0 / (prec0 + rec0)) : 0.0;
            rep.macro_f1 = 0.5 * (rep.f1_ben + rep.f1_mal);
            rep.weighted_f1 = (static_cast<double>(rep.tn + rep.fp) * rep.f1_ben +
                               static_cast<double>(rep.tp + rep.fn) * rep.f1_mal) /
                              total;
        }

        if (!lat_us.empty()) {
            double sum = 0.0;
            for (double v : lat_us) sum += v;
            rep.mean_us = sum / static_cast<double>(lat_us.size());
            std::sort(lat_us.begin(), lat_us.end());
            auto pct = [&](double p) {
                size_t idx = static_cast<size_t>(p * static_cast<double>(lat_us.size() - 1));
                return lat_us[idx];
            };
            rep.p50_us = pct(0.50);
            rep.p95_us = pct(0.95);
            rep.p99_us = pct(0.99);
        }

        return rep;
    }

private:
    FeatureExtractor& extractor_;
    const HeuristicFilter& heuristics_;
    const KnnCadDetector& knncad_;
    std::string mode_;
    double w_h_;
    double w_thresh_;
};

} // namespace hybrid_ids
