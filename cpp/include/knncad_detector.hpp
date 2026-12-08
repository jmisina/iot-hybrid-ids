#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <string>
#include <vector>

#include "feature_extractor.hpp"
#include "simple_json.hpp"

namespace hybrid_ids {

struct KnnCadResult {
    double alpha{0.0};
    double p_value{1.0};
    double anomaly_score{0.0};
};

class KnnCadDetector {
public:
    void load_model(const std::string& model_json_path) {
        JsonValue root = SimpleJsonParser::parse_file(model_json_path);
        k_ = root.at("k").as_int();
        window_size_ = root.at("window_size").as_int();
        epsilon_pass_ = root.at("epsilon_pass").as_double();
        epsilon_suspicious_ = root.at("epsilon_suspicious").as_double();

        sorted_alphas_.clear();
        for (const auto& v : root.at("sorted_alphas").as_array()) {
            sorted_alphas_.push_back(v.as_double());
        }

        // Contiguous flat layout (W * NUM_FEATURES) for cache-friendly SIMD loops
        ref_flat_.clear();
        const auto& pts = root.at("reference_points").as_array();
        ref_flat_.reserve(pts.size() * NUM_FEATURES);
        for (const auto& row : pts) {
            const auto& arr = row.as_array();
            for (size_t j = 0; j < NUM_FEATURES; ++j) {
                ref_flat_.push_back(arr[j].as_double());
            }
        }
        window_size_ = static_cast<int>(pts.size());
    }

    KnnCadResult score(const std::array<double, NUM_FEATURES>& x) const {
        // Maintain top-k smallest squared distances with zero heap allocations
        std::array<double, 8> best_sq{};
        const int k_eff = std::min(k_, 8);
        for (int i = 0; i < k_eff; ++i) {
            best_sq[i] = std::numeric_limits<double>::infinity();
        }
        double max_best = std::numeric_limits<double>::infinity();
        int max_idx = 0;

        for (int i = 0; i < window_size_; ++i) {
            const double* row = ref_flat_.data() + static_cast<size_t>(i) * NUM_FEATURES;
            double sq = 0.0;
            for (size_t j = 0; j < NUM_FEATURES; ++j) {
                double d = row[j] - x[j];
                sq += d * d;
            }
            if (sq < max_best) {
                best_sq[max_idx] = sq;
                max_best = best_sq[0];
                max_idx = 0;
                for (int m = 1; m < k_eff; ++m) {
                    if (best_sq[m] > max_best) {
                        max_best = best_sq[m];
                        max_idx = m;
                    }
                }
            }
        }

        double alpha = 0.0;
        for (int i = 0; i < k_eff; ++i) {
            alpha += std::sqrt(std::max(0.0, best_sq[i]));
        }

        auto it = std::lower_bound(sorted_alphas_.begin(), sorted_alphas_.end(), alpha);
        int count_ge = static_cast<int>(sorted_alphas_.end() - it);
        double p_value = static_cast<double>(count_ge + 1) / static_cast<double>(window_size_ + 1);
        return {alpha, p_value, 1.0 - p_value};
    }

    double epsilon_pass() const { return epsilon_pass_; }
    double epsilon_suspicious() const { return epsilon_suspicious_; }

private:
    int k_{3};
    int window_size_{0};
    double epsilon_pass_{0.05};
    double epsilon_suspicious_{0.10};
    std::vector<double> sorted_alphas_;
    std::vector<double> ref_flat_;
};

} // namespace hybrid_ids
