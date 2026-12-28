#include "JsonSerializer.h"
#include <json/json.hpp>

#include <fstream>
#include <stdexcept>

using namespace std;
using json = nlohmann::json;

static const int JSON_FORMAT_VERSION = 1;

static json recordToJson(const AntivirusRecord& rec) {
    json scores;
    scores["protection"] = rec.getScoreProtection();
    scores["performance"] = rec.getScorePerformance();
    scores["features"] = rec.getScoreFeatures();
    scores["falsePos"] = rec.getScoreFalsePos();

    json obj;
    obj["name"] = rec.getName();
    obj["vendor"] = rec.getVendor();
    obj["version"] = rec.getVersion();
    obj["updateDate"] = rec.getUpdateDate();
    obj["licenseType"] = rec.getLicenseType();
    obj["releaseYear"] = rec.getReleaseYear();
    obj["isActive"] = rec.getIsActive();
    obj["scores"] = scores;

    obj["url"] = rec.getUrl();
    obj["notes"] = rec.getNotes();
    obj["platforms"] = rec.getPlatforms();
    obj["tags"] = rec.getTags();

    return obj;
}

static AntivirusRecord jsonToRecord(const json& j) {
    const json& sc = j.at("scores");

    AntivirusRecord rec(
        j.at("name").get<string>(),
        j.at("vendor").get<string>(),
        j.at("version").get<string>(),
        j.at("updateDate").get<string>(),
        j.at("licenseType").get<int>(),
        j.at("releaseYear").get<int>(),
        sc.at("protection").get<double>(),
        sc.at("performance").get<double>(),
        sc.at("features").get<double>(),
        sc.at("falsePos").get<double>(),
        j.value("isActive", true)
    );
    rec.setUrl(j.value("url", string()));
    rec.setNotes(j.value("notes", string()));
    rec.setPlatforms(j.value("platforms", vector<string>{}));
    rec.setTags(j.value("tags", vector<string>{}));
    return rec;
}

vector<AntivirusRecord> JsonSerializer::importFromFile(const string& path, vector<string>* errors) {
    ifstream file(path);
    if (!file.is_open()) {
        throw runtime_error("Ошибка: Не удалось открыть JSON: " + path);
    }
    json root;
    try {
        root = json::parse(file);
    } catch (const json::parse_error& err) {
        throw runtime_error("Ошибка: Ошибка разбора JSON: " + string(err.what()));
    }

    if (!root.is_object()) {
        throw runtime_error("Ошибка: Корень JSON должен быть объектом");
    }

    int version = root.value("version", 0);
    if (version != JSON_FORMAT_VERSION) {
        throw runtime_error("Ошибка: Неподдерживаемая версия JSON: " + to_string(version));
    }

    const json& arr = root.at("records");
    if (!arr.is_array()) {
        throw runtime_error("Ошибка: Поле records должно быть массивом");
    }

    vector<AntivirusRecord> result;
    for (size_t i = 0; i < arr.size(); ++i) {
        try {
            result.push_back(jsonToRecord(arr[i]));
        } catch (const exception& err) {
            if (errors) {
                errors->push_back("Запись " + to_string(i + 1) + ": " + err.what());
            }
        }
    }
    return result;
}

void JsonSerializer::exportToFile(const string& path, const vector<AntivirusRecord>& records) {
    json arr = json::array();
    for (const auto& rec : records) {
        rec.validate();
        arr.push_back(recordToJson(rec));
    }
    json root;
    root["version"] = JSON_FORMAT_VERSION;
    root["records"] = arr;

    // сериализуем в строку до открытия файла
    const string text = root.dump(2) + '\n';

    ofstream file(path, ios::binary);
    if (!file.is_open()) {
        throw runtime_error("Ошибка: Не удалось открыть JSON для записи: " + path);
    }
    file << text;
    file.close();
    if (file.fail()) {
        throw runtime_error("Ошибка: Не удалось записать JSON");
    }
}