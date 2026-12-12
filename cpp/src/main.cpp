#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

#include "feature_extractor.hpp"
#include "heuristic_filter.hpp"
#include "hybrid_pipeline.hpp"
#include "knncad_detector.hpp"
#include "simple_json.hpp"

using namespace hybrid_ids;

namespace {

std::string escape_json(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else out.push_back(c);
    }
    return out;
}

void write_report_json(const BenchmarkReport& r, const std::string& out_path) {
    std::ofstream ofs(out_path);
    ofs << std::fixed << std::setprecision(6);
    ofs << "{\n";
    ofs << "  \"implementation\": \"cpp\",\n";
    ofs << "  \"mode\": \"" << r.mode << "\",\n";
    ofs << "  \"input_file\": \"" << escape_json(r.input_file) << "\",\n";
    ofs << "  \"total_flows\": " << r.total_flows << ",\n";
    ofs << "  \"elapsed_sec\": " << r.elapsed_sec << ",\n";
    ofs << "  \"throughput_flows_per_sec\": " << r.throughput << ",\n";
    ofs << "  \"tier1_handled\": " << r.tier1_handled << ",\n";
    ofs << "  \"tier2_handled\": " << r.tier2_handled << ",\n";
    ofs << "  \"tier1_offload_ratio_pct\": " << r.tier1_offload_pct << ",\n";
    ofs << "  \"metrics\": {\n";
    ofs << "    \"accuracy\": " << r.accuracy << ",\n";
    ofs << "    \"precision_malicious\": " << r.precision_mal << ",\n";
    ofs << "    \"recall_malicious\": " << r.recall_mal << ",\n";
    ofs << "    \"f1_malicious\": " << r.f1_mal << ",\n";
    ofs << "    \"f1_benign\": " << r.f1_ben << ",\n";
    ofs << "    \"macro_f1\": " << r.macro_f1 << ",\n";
    ofs << "    \"weighted_f1\": " << r.weighted_f1 << "\n";
    ofs << "  },\n";
    ofs << "  \"confusion_matrix\": {\n";
    ofs << "    \"tn\": " << r.tn << ", \"fp\": " << r.fp << ", \"fn\": " << r.fn << ", \"tp\": " << r.tp << "\n";
    ofs << "  },\n";
    ofs << "  \"latency_us\": {\n";
    ofs << "    \"mean_us\": " << r.mean_us << ", \"p50_us\": " << r.p50_us
        << ", \"p95_us\": " << r.p95_us << ", \"p99_us\": " << r.p99_us << "\n";
    ofs << "  },\n";
    ofs << "  \"resources\": {\n";
    ofs << "    \"avg_ram_mb\": " << r.resources.avg_ram_mb << ",\n";
    ofs << "    \"peak_ram_mb\": " << r.resources.peak_ram_mb << ",\n";
    ofs << "    \"avg_cpu_pct\": " << r.resources.avg_cpu_pct << ",\n";
    ofs << "    \"peak_cpu_pct\": " << r.resources.peak_cpu_pct << ",\n";
    ofs << "    \"samples\": " << r.resources.samples << "\n";
    ofs << "  }\n";
    ofs << "}\n";
}

} // namespace

int main(int argc, char* argv[]) {
    std::string mode = "cascade";
    std::string input_path;
    std::string config_path = "configs/heuristics.json";
    std::string scaler_path = "models/scaler.json";
    std::string model_path = "models/knncad_ref.json";
    std::string output_path;
    uint64_t max_flows = 0;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next_val = [&]() -> std::string {
            if (i + 1 >= argc) throw std::runtime_error("Missing value for " + arg);
            return argv[++i];
        };
        if (arg == "--mode") mode = next_val();
        else if (arg == "--input") input_path = next_val();
        else if (arg == "--config") config_path = next_val();
        else if (arg == "--scaler") scaler_path = next_val();
        else if (arg == "--model") model_path = next_val();
        else if (arg == "--output") output_path = next_val();
        else if (arg == "--max-flows") max_flows = std::stoull(next_val());
    }

    if (input_path.empty()) {
        std::cerr << "Usage: iot_hybrid_guard --mode <heuristic|knncad|cascade|weighted> "
                     "--input <stream.csv> [--config ...] [--scaler ...] [--model ...] [--output ...]\n";
        return 1;
    }

    try {
        JsonValue cfg = SimpleJsonParser::parse_file(config_path);
        double window_sec = cfg.at("window_sec").as_double();
        double w_h = cfg.at("fusion").at("weighted_heuristic_weight").as_double();
        double w_th = cfg.at("fusion").at("weighted_threshold").as_double();

        FeatureExtractor extractor(window_sec);
        extractor.load_scaler(scaler_path);

        HeuristicFilter heuristics;
        heuristics.load_config(config_path);

        KnnCadDetector knncad;
        knncad.load_model(model_path);

        HybridPipeline pipeline(extractor, heuristics, knncad, mode, w_h, w_th);
        BenchmarkReport r = pipeline.run_csv(input_path, max_flows);

        if (!output_path.empty()) {
            write_report_json(r, output_path);
        }

        std::cout << std::fixed << std::setprecision(2)
                  << "[CPP    | " << std::left << std::setw(9) << r.mode << "] "
                  << "flows=" << r.total_flows
                  << " | time=" << r.elapsed_sec << "s"
                  << " | thr=" << r.throughput << " flow/s"
                  << " | offload=" << r.tier1_offload_pct << "%"
                  << std::setprecision(4)
                  << " | Acc=" << r.accuracy
                  << " F1=" << r.f1_mal
                  << " MacroF1=" << r.macro_f1
                  << " | TN=" << r.tn << " FP=" << r.fp << " FN=" << r.fn << " TP=" << r.tp
                  << std::setprecision(1)
                  << " | p50=" << r.p50_us << "us p95=" << r.p95_us << "us"
                  << " | RAM=" << r.resources.peak_ram_mb << "MB\n";
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
