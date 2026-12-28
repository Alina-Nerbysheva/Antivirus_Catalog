#include "CatalogService.h"
#include "JsonSerializer.h"
#include "util/strings.h"

#include <cctype>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <stdexcept>
#include <algorithm>
#include <filesystem>
#include <map>

using namespace std;

static time_t dateToTime(int year, int month, int day) {
    tm time;
    memset(&time, 0, sizeof(time));
    time.tm_year = year - 1900;
    time.tm_mon = month - 1;
    time.tm_mday = day;
    time.tm_hour = 12;
    return mktime(&time);
}

BatchImportResult importFolder(const string& folderPath, BinaryStorage& mainStorage, const function<void(int, int)>& progress) {
    BatchImportResult result;

    if (!filesystem::exists(folderPath) || !filesystem::is_directory(folderPath)) {
        result.errors.push_back("Папка не найдена: " + folderPath);
        return result;
    }
    vector<string> files;
    for (const auto& entry : filesystem::directory_iterator(folderPath)) {
        if (!entry.is_regular_file()) continue;
        string ext = entry.path().extension().string();
        for (auto& c : ext) c = (char)tolower((unsigned char)c);
        if (ext == ".json" || ext == ".csv") {
            files.push_back(entry.path().string());
        }
    }
    if (files.empty()) {
        result.errors.push_back("В папке нет файлов .json или .csv");
        return result;
    }
    vector<AntivirusRecord> existing = mainStorage.readAll();

    auto isDuplicate = [&](const AntivirusRecord& rec) {
        for (const auto& e : existing) {
            if (lowerCopy(e.getName()) == lowerCopy(rec.getName()) && lowerCopy(e.getVendor()) == lowerCopy(rec.getVendor()) &&
                lowerCopy(e.getVersion()) == lowerCopy(rec.getVersion())) return true;
        }
        return false;
    };
    for (size_t i = 0; i < files.size(); ++i) {
        if (progress) progress((int)i, (int)files.size());
        result.filesProcessed++;
        const string& path = files[i];
        vector<AntivirusRecord> batch;
        try {
            bool isJson = path.size() >= 5 && lowerCopy(path.substr(path.size() - 5)) == ".json";
            if (isJson) {
                batch = JsonSerializer::importFromFile(path, &result.errors);
            } else {
                size_t imported = importFromCsv(path, mainStorage, &result.errors);
                result.recordsImported += imported;
                existing = mainStorage.readAll();
                continue;
            }
        } catch (const exception& err) {
            result.errors.push_back(path + ": " + err.what());
            continue;
        }

        for (const auto& rec : batch) {
            if (isDuplicate(rec)) {
                result.recordsSkipped++;
                continue;
            }
            try {
                mainStorage.appendRecord(rec);
                existing.push_back(rec);
                result.recordsImported++;
            } catch (const exception& err) {
                result.errors.push_back(rec.getName() + ": " + err.what());
            }
        }
    }
    if (progress) progress((int)files.size(), (int)files.size());
    return result;
}

vector<AntivirusRecord> sortRecords(vector<AntivirusRecord> items, int sortField, bool up) {
    auto cmp = [sortField, up](const AntivirusRecord& a, const AntivirusRecord& b) {
        bool less = false;
        switch (sortField) {
            case SORT_BY_NAME: less = lowerCopy(a.getName()) < lowerCopy(b.getName());   break;
            case SORT_BY_VENDOR: less = lowerCopy(a.getVendor()) < lowerCopy(b.getVendor()); break;
            case SORT_BY_VERSION: less = lowerCopy(a.getVersion()) < lowerCopy(b.getVersion());break;
            case SORT_BY_UPDATE_DATE: less = a.getUpdateDate() < b.getUpdateDate();  break;
            case SORT_BY_LICENSE: less = a.getLicenseType() < b.getLicenseType(); break;
            case SORT_BY_YEAR: less = a.getReleaseYear() < b.getReleaseYear(); break;
            case SORT_BY_RATING: less = a.calculateTotalRating() < b.calculateTotalRating(); break;
            default: less = false; break;
        }
        return up ? less : !less;
    };
    stable_sort(items.begin(), items.end(), cmp);
    return items;
}

vector<AntivirusRecord> filterRecords(const vector<AntivirusRecord>& items, const FilterParams& parameters) {
    vector<AntivirusRecord> res;
    string tagLower = lowerCopy(parameters.tag);
    for (size_t i = 0; i < items.size(); i++) {
        const AntivirusRecord& item = items[i];
        if (parameters.licenseType >= 1 && parameters.licenseType <= 3 && item.getLicenseType() != parameters.licenseType) {
            continue;
        }
        if (item.getReleaseYear() < parameters.minYear) {
            continue;
        }
        if (item.calculateTotalRating() + 1e-9 < parameters.minRating) {
            continue;
        }
        if (!parameters.platform.empty()) {
            auto platforms = item.getPlatforms();
            bool found = false;
            for (const auto& p : platforms) {
                if (p == parameters.platform) { found = true; break; }
            }
            if (!found) continue;
        }
        if (!tagLower.empty()) {
            auto tags = item.getTags();
            bool found = false;
            for (const auto& t : tags) {
                if (lowerCopy(t).find(tagLower) != string::npos) { found = true; break; }
            }
            if (!found) continue;
        }
        res.push_back(item);
    }
    return res;
}

int daysSinceDate(const string& dateStr) {
    if (!AntivirusRecord::isValidDateString(dateStr)) return -1;
    if (dateStr.size() != 10) return 0;
    int year = (dateStr[0] - '0') * 1000 + (dateStr[1] - '0') * 100 + (dateStr[2] - '0') * 10 + (dateStr[3] - '0');
    int month = (dateStr[5] - '0') * 10 + (dateStr[6] - '0');
    int day = (dateStr[8] - '0') * 10 + (dateStr[9] - '0');

    time_t recTime = dateToTime(year, month, day);
    time_t nowTime = time(nullptr);
    if (recTime == (time_t)-1 || nowTime == (time_t)-1) return -1;

    int days = (int)(difftime(nowTime, recTime) / (60.0 * 60.0 * 24.0));
    return days < 0 ? 0 : days;
}

bool isOutdated(const AntivirusRecord& rec, int maxAgeDays) {
    if (maxAgeDays < 0) maxAgeDays = 365;
    int days = daysSinceDate(rec.getUpdateDate());
    if (days < 0) return true;
    return days > maxAgeDays;
}

size_t exportHighRateCom(BinaryStorage& mainStorage, BinaryStorage& filteredStorage) {
    vector<AntivirusRecord> all = mainStorage.readAll();
    vector<AntivirusRecord> selected;

    for (size_t i = 0; i < all.size(); i++) {
        if (all[i].getLicenseType() == 1 && all[i].calculateTotalRating() + 1e-9 >= 8.0) {
            selected.push_back(all[i]);
        }
    }
    filteredStorage.overwriteAll(selected);
    return selected.size();
}

size_t exportToCsv(const string& filePath, const vector<AntivirusRecord>& items) {
    ofstream out(filePath, ios::out | ios::trunc);
    if (!out.is_open()) {
        throw runtime_error("Ошибка файла: не удалось открыть файл для экспорта.");
    }
    out << "Название;Разработчик;Версия;Дата обновления;Лицензия;Год выпуска;Защита;Скорость;Функции;Ложные тревоги;URL;Заметки;Платформы;Теги\n";

    size_t count = 0;
    for (size_t i = 0; i < items.size(); i++) {
        const AntivirusRecord& item = items[i];
        
        out << item.getName() << ";" << item.getVendor() << ";" << item.getVersion() << ";" << item.getUpdateDate() << ";" << item.getLicenseType() << ";"
            << item.getReleaseYear() << ";" << fixed << setprecision(1) << item.getScoreProtection() << ";" << item.getScorePerformance() << ";"
            << item.getScoreFeatures() << ";" << item.getScoreFalsePos() << ";" << item.getUrl() << ";" << item.getNotes() << ";"
            << joinByComma(item.getPlatforms()) << ";" << joinByComma(item.getTags()) << endl;
        if (out.good()) count++;
    }
    if (!out.good()) {
        throw runtime_error("Ошибка файла: ошибка при записи CSV-файла");
    }
    return count;
}

size_t importFromCsv(const string& filePath, BinaryStorage& mainStorage, vector<string>* errors) {
    ifstream in(filePath);
    if (!in.is_open()) {
        throw runtime_error("Ошибка файла: не удалось открыть файл для импорта");
    }
    size_t imported = 0;
    size_t lineNum = 0;
    string line;

    vector<AntivirusRecord> existing = mainStorage.readAll();
    while (getline(in, line)) {
        lineNum++;
        if (line.empty()) continue;
        if (lineNum == 1 && (line.find("name;") == 0 || line.find("\xEF\xBB\xBFname;") == 0 || line.find("Название;") == 0)) continue;
        vector<string> cols = splitBySemicolon(line);
        if (cols.size() < 10) {
            if (errors) errors->push_back("Строка " + to_string(lineNum) + ": мало полей");
            continue;
        }
        try {
            int lic = stoi(cols[4]);
            int year = stoi(cols[5]);
            double p = stod(cols[6]);
            double perf = stod(cols[7]);
            double feat = stod(cols[8]);
            double fp = stod(cols[9]);

            AntivirusRecord rec(cols[0], cols[1], cols[2], cols[3], lic, year, p, perf, feat, fp, true);
            if (cols.size() >= 11) rec.setUrl(cols[10]);
            if (cols.size() >= 12) rec.setNotes(cols[11]);
            if (cols.size() >= 13) rec.setPlatforms(splitByComma(cols[12]));
            if (cols.size() >= 14) rec.setTags(splitByComma(cols[13]));
            bool isDuplicate = false;
            for (size_t i = 0; i < existing.size(); i++) {
                if (lowerCopy(existing[i].getName()) == lowerCopy(rec.getName()) &&
                    lowerCopy(existing[i].getVendor()) == lowerCopy(rec.getVendor()) &&
                    lowerCopy(existing[i].getVersion()) == lowerCopy(rec.getVersion())) {
                    isDuplicate = true;
                    break;
                }
            }
            if (isDuplicate) {
                if (errors) errors->push_back("Строка " + to_string(lineNum) + ": дубликат пропущен");
                continue;
            }
            existing.push_back(rec); // ловит дубликаты внутри CSV
            mainStorage.appendRecord(rec);
            imported++;
        } catch (const exception& error) {
            if (errors) errors->push_back("Строка " + to_string(lineNum) + ": " + error.what());
        }
    }
    return imported;
}

StatsInfo calcStats(const vector<AntivirusRecord>& items, int maxAgeDays) {
    StatsInfo stats;
    stats.totalCount = items.size();
    stats.commercialCount = 0;
    stats.freeCount = 0;
    stats.freemiumCount = 0;
    stats.outdatedCount = 0;
    stats.avgCommercialRating = 0.0;
    stats.avgFreeRating = 0.0;
    stats.avgFreemiumRating = 0.0;
    stats.latestUpdateDate = "";
    stats.hasTopRecord = false;

    double sum1 = 0.0;
    double sum2 = 0.0;
    double sum3 = 0.0;

    for (size_t i = 0; i < items.size(); i++) {
        const AntivirusRecord& item = items[i];
        double rating = item.calculateTotalRating();

        if (item.getLicenseType() == 1) {
            stats.commercialCount++;
            sum1 += rating;
        } else if (item.getLicenseType() == 2) {
            stats.freeCount++;
            sum2 += rating;
        } else if (item.getLicenseType() == 3) {
            stats.freemiumCount++;
            sum3 += rating;
        }
        if (isOutdated(item, maxAgeDays)) {
            stats.outdatedCount++;
        }
        if (stats.latestUpdateDate.empty() || item.getUpdateDate() > stats.latestUpdateDate) {
            stats.latestUpdateDate = item.getUpdateDate();
        }
        if (!stats.hasTopRecord || rating > stats.topRecord.calculateTotalRating()) {
            stats.topRecord = item;
            stats.hasTopRecord = true;
        }
    }
    if (stats.commercialCount > 0) {
        stats.avgCommercialRating = sum1 / (double)stats.commercialCount;
    }
    if (stats.freeCount > 0) {
        stats.avgFreeRating = sum2 / (double)stats.freeCount;
    }
    if (stats.freemiumCount > 0) {
        stats.avgFreemiumRating = sum3 / (double)stats.freemiumCount;
    }
    return stats;
}

static string recordKey(const AntivirusRecord& rec) {
    return lowerCopy(rec.getName()) + "|" + lowerCopy(rec.getVendor()) + "|" + lowerCopy(rec.getVersion());
}

static string formatDouble(double v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%.1f", v);
    return string(buf);
}

static vector<FieldMismatch> compareRecords(const AntivirusRecord& ours, const AntivirusRecord& ref) {
    vector<FieldMismatch> diffs;

    auto addIfDiff = [&](const string& field, const string& a, const string& b) {
        if (a != b) diffs.push_back({field, a, b});
    };

    addIfDiff("updateDate", ours.getUpdateDate(), ref.getUpdateDate());
    addIfDiff("licenseType", AntivirusRecord::licenseTypeToString(ours.getLicenseType()), AntivirusRecord::licenseTypeToString(ref.getLicenseType()));
    addIfDiff("releaseYear", to_string(ours.getReleaseYear()), to_string(ref.getReleaseYear()));
    addIfDiff("rating", formatDouble(ours.calculateTotalRating()), formatDouble(ref.calculateTotalRating()));
    addIfDiff("protection", formatDouble(ours.getScoreProtection()), formatDouble(ref.getScoreProtection()));
    addIfDiff("performance", formatDouble(ours.getScorePerformance()), formatDouble(ref.getScorePerformance()));
    addIfDiff("features", formatDouble(ours.getScoreFeatures()), formatDouble(ref.getScoreFeatures()));
    addIfDiff("falsePos", formatDouble(ours.getScoreFalsePos()), formatDouble(ref.getScoreFalsePos()));
    addIfDiff("url", ours.getUrl(), ref.getUrl());

    // платформы и теги
    auto setEqual = [](vector<string> a, vector<string> b) {
        sort(a.begin(), a.end());
        sort(b.begin(), b.end());
        return a == b;
    };
    if (!setEqual(ours.getPlatforms(), ref.getPlatforms())) {
        diffs.push_back({"platforms", joinBySemicolon(ours.getPlatforms()), joinBySemicolon(ref.getPlatforms())});
    }
    if (!setEqual(ours.getTags(), ref.getTags())) {
        diffs.push_back({"tags", joinBySemicolon(ours.getTags()), joinBySemicolon(ref.getTags())});
    }
    return diffs;
}

VerificationReport verifyAgainstReference(const vector<AntivirusRecord>& ours, const vector<AntivirusRecord>& reference) {
    VerificationReport report;
    report.totalChecked = ours.size();

    map<string, size_t> ourIndex; // ключ
    for (size_t i = 0; i < ours.size(); ++i) ourIndex[recordKey(ours[i])] = i;

    map<string, size_t> refIndex; // эталон
    for (size_t i = 0; i < reference.size(); ++i) refIndex[recordKey(reference[i])] = i;

    for (const auto& rec : ours) {
        string key = recordKey(rec);
        auto it = refIndex.find(key);
        if (it == refIndex.end()) {
            report.missingInReference.push_back(rec.getName() + " v" + rec.getVersion());
            continue;
        }
        auto diffs = compareRecords(rec, reference[it->second]);
        if (diffs.empty()) {
            report.matched++;
        } else {
            RecordMismatch rm;
            rm.name = rec.getName();
            rm.vendor = rec.getVendor();
            rm.version = rec.getVersion();
            rm.fields = diffs;
            report.mismatches.push_back(rm);
        }
    }
    for (const auto& rec : reference) { // что есть в эталоне, но нет у нас
        if (ourIndex.find(recordKey(rec)) == ourIndex.end()) report.missingInCatalog.push_back(rec.getName() + " v" + rec.getVersion());
    }
    return report;
}