#pragma once

#include <cctype>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace hybrid_ids {

struct JsonValue {
    using Object = std::map<std::string, JsonValue>;
    using Array = std::vector<JsonValue>;
    using Variant = std::variant<std::nullptr_t, bool, double, std::string, Array, Object>;

    Variant data{nullptr};

    bool is_object() const { return std::holds_alternative<Object>(data); }
    bool is_array() const { return std::holds_alternative<Array>(data); }
    bool is_string() const { return std::holds_alternative<std::string>(data); }
    bool is_number() const { return std::holds_alternative<double>(data); }
    bool is_bool() const { return std::holds_alternative<bool>(data); }

    const Object& as_object() const { return std::get<Object>(data); }
    const Array& as_array() const { return std::get<Array>(data); }
    const std::string& as_string() const { return std::get<std::string>(data); }
    double as_double() const { return std::get<double>(data); }
    int as_int() const { return static_cast<int>(std::get<double>(data)); }
    bool as_bool() const { return std::get<bool>(data); }

    const JsonValue& at(const std::string& key) const {
        return as_object().at(key);
    }

    bool contains(const std::string& key) const {
        return is_object() && as_object().find(key) != as_object().end();
    }
};

class SimpleJsonParser {
public:
    static JsonValue parse_file(const std::string& path) {
        std::ifstream ifs(path);
        if (!ifs) {
            throw std::runtime_error("Cannot open JSON file: " + path);
        }
        std::ostringstream oss;
        oss << ifs.rdbuf();
        SimpleJsonParser parser(oss.str());
        return parser.parse_value();
    }

private:
    explicit SimpleJsonParser(std::string src) : s_(std::move(src)), pos_(0) {}

    void skip_ws() {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
    }

    char peek() {
        skip_ws();
        if (pos_ >= s_.size()) {
            throw std::runtime_error("Unexpected end of JSON");
        }
        return s_[pos_];
    }

    JsonValue parse_value() {
        char c = peek();
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') return JsonValue{parse_string()};
        if (c == 't' || c == 'f') return parse_bool();
        if (c == 'n') return parse_null();
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parse_number();
        throw std::runtime_error(std::string("Unexpected JSON char: ") + c);
    }

    JsonValue parse_object() {
        ++pos_; // '{'
        JsonValue::Object obj;
        if (peek() == '}') {
            ++pos_;
            return JsonValue{std::move(obj)};
        }
        while (true) {
            std::string key = parse_string();
            if (peek() != ':') throw std::runtime_error("Expected ':' in JSON object");
            ++pos_;
            obj.emplace(std::move(key), parse_value());
            char next = peek();
            if (next == '}') {
                ++pos_;
                break;
            }
            if (next != ',') throw std::runtime_error("Expected ',' or '}' in JSON object");
            ++pos_;
        }
        return JsonValue{std::move(obj)};
    }

    JsonValue parse_array() {
        ++pos_; // '['
        JsonValue::Array arr;
        if (peek() == ']') {
            ++pos_;
            return JsonValue{std::move(arr)};
        }
        while (true) {
            arr.push_back(parse_value());
            char next = peek();
            if (next == ']') {
                ++pos_;
                break;
            }
            if (next != ',') throw std::runtime_error("Expected ',' or ']' in JSON array");
            ++pos_;
        }
        return JsonValue{std::move(arr)};
    }

    std::string parse_string() {
        if (peek() != '"') throw std::runtime_error("Expected '\"'");
        ++pos_;
        std::string out;
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return out;
            if (c == '\\' && pos_ < s_.size()) {
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default: out.push_back(esc); break;
                }
            } else {
                out.push_back(c);
            }
        }
        throw std::runtime_error("Unterminated JSON string");
    }

    JsonValue parse_number() {
        skip_ws();
        const char* start = s_.c_str() + pos_;
        char* end = nullptr;
        double val = std::strtod(start, &end);
        if (end == start) throw std::runtime_error("Invalid JSON number");
        pos_ = static_cast<size_t>(end - s_.c_str());
        return JsonValue{val};
    }

    JsonValue parse_bool() {
        skip_ws();
        if (s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            return JsonValue{true};
        }
        if (s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            return JsonValue{false};
        }
        throw std::runtime_error("Invalid JSON boolean");
    }

    JsonValue parse_null() {
        skip_ws();
        if (s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            return JsonValue{nullptr};
        }
        throw std::runtime_error("Invalid JSON null");
    }

    std::string s_;
    size_t pos_;
};

} // namespace hybrid_ids
