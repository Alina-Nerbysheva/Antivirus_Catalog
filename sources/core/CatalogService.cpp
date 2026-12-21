#include "CatalogService.h"

#include <cctype>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <stdexcept>

using namespace std;

static string lowerCopy(string str) {
    for (size_t i = 0; i < str.size(); i++) {
        str[i] = (char)tolower((unsigned char)str[i]);
    }
    return str;
}

static time_t dateToTime(int year, int month, int day) {
    tm time;
    memset(&time, 0, sizeof(time));
    time.tm_year = year - 1900;
    time.tm_mon = month - 1;
    time.tm_mday = day;
    time.tm_hour = 12;
    return mktime(&time);
}

static vector<string> splitLine(const string& line) {
    vector<string> parts;
    string cur;
    for (size_t i = 0; i < line.size(); i++) {
        if (line[i] == '\r') {
            continue;
        }
        if (line[i] == ';') {
            parts.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(line[i]);
        }
    }
    parts.push_back(cur);
    return parts;
}

vector<AntivirusRecord> sortRecords(vector<AntivirusRecord> items, int sortField, bool up) {
    for (size_t i = 0; i < items.size(); i++) {
        for (size_t j = i + 1; j < items.size(); j++) {
            bool swapNeeded = false;

            if (sortField == SORT_BY_NAME) {
                string a = lowerCopy(items[i].getName());
                string b = lowerCopy(items[j].getName());
                swapNeeded = up ? (a > b) : (a < b);
            } else if (sortField == SORT_BY_VENDOR) {
                string a = lowerCopy(items[i].getVendor());
                string b = lowerCopy(items[j].getVendor());
                swapNeeded = up ? (a > b) : (a < b);
            } else if (sortField == SORT_BY_VERSION) {
                string a = lowerCopy(items[i].getVersion());
                string b = lowerCopy(items[j].getVersion());
                swapNeeded = up ? (a > b) : (a < b);
            } else if (sortField == SORT_BY_UPDATE_DATE) {
                swapNeeded = up ? (items[i].getUpdateDate() > items[j].getUpdateDate()) : (items[i].getUpdateDate() < items[j].getUpdateDate());
            } else if (sortField == SORT_BY_LICENSE) {
                swapNeeded = up ? (items[i].getLicenseType() > items[j].getLicenseType()) : (items[i].getLicenseType() < items[j].getLicenseType());
            } else if (sortField == SORT_BY_YEAR) {
                swapNeeded = up ? (items[i].getReleaseYear() > items[j].getReleaseYear()) : (items[i].getReleaseYear() < items[j].getReleaseYear());
            } else if (sortField == SORT_BY_RATING) {
                double r1 = items[i].calculateTotalRating();
                double r2 = items[j].calculateTotalRating();
                swapNeeded = up ? (r1 > r2) : (r1 < r2);
            }

            if (swapNeeded) {
                AntivirusRecord tmp = items[i];
                items[i] = items[j];
                items[j] = tmp;
            }
        }
    }
    return items;
}

vector<AntivirusRecord> filterRecords(const vector<AntivirusRecord>& items, const FilterParams& parameters) {
    vector<AntivirusRecord> res;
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
        res.push_back(item);
    }
    return res;
}

int daysSinceDate(const string& dateStr) {
    if (dateStr.size() != 10) { return 0; }
    int year = (dateStr[0] - '0') * 1000 + (dateStr[1] - '0') * 100 + (dateStr[2] - '0') * 10 + (dateStr[3] - '0');
    int month = (dateStr[5] - '0') * 10 + (dateStr[6] - '0');
    int day = (dateStr[8] - '0') * 10 + (dateStr[9] - '0');

    time_t recTime = dateToTime(year, month, day);
    time_t nowTime = time(nullptr);
    if (recTime == (time_t)-1 || nowTime == (time_t)-1) { return 0; }

    int days = (int)(difftime(nowTime, recTime) / (60.0 * 60.0 * 24.0));
    return days < 0 ? 0 : days;
}

bool isOutdated(const AntivirusRecord& rec, int maxAgeDays) {
    if (maxAgeDays < 0) { maxAgeDays = 365; }
    return daysSinceDate(rec.getUpdateDate()) > maxAgeDays;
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
    out << "Название;Разработчик;Версия;Дата обновления;Лицензия;Год выпуска;Защита;Скорость;Функции;Ложные тревоги\n";

    size_t count = 0;
    for (size_t i = 0; i < items.size(); i++) {
        const AntivirusRecord& item = items[i];
        out << item.getName() << ";" << item.getVendor() << ";" << item.getVersion() << ";" << item.getUpdateDate() << ";" << item.getLicenseType() << ";"
            << item.getReleaseYear() << ";" << fixed << setprecision(1) << item.getScoreProtection() << ";" << item.getScorePerformance() << ";"
            << item.getScoreFeatures() << ";" << item.getScoreFalsePos() << "\n";
        if (out.good()) {
            count++;
        }
    }
    if (!out.good()) {
        throw runtime_error("Ошибка файла: ошибка при записи CSV-файла.");
    }
    return count;
}

size_t importFromCsv(const string& filePath, BinaryStorage& mainStorage, vector<string>* errors) {
    ifstream in(filePath);
    if (!in.is_open()) {
        throw runtime_error("Ошибка файла: не удалось открыть файл для импорта.");
    }
    size_t imported = 0;
    size_t lineNum = 0;
    string line;

    vector<AntivirusRecord> existing = mainStorage.readAll();
    while (getline(in, line)) {
        lineNum++;
        if (line.empty()) continue;
        if (lineNum == 1 && (line.find("name;") == 0 || line.find("\xEF\xBB\xBFname;") == 0 || line.find("Название;") == 0)) continue;
        vector<string> cols = splitLine(line);
        if (cols.size() < 10) {
            if (errors) errors->push_back("Строка " + to_string(lineNum) + ": мало полей.");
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
            existing.push_back(rec); // ловит дубликаты и внутри самого CSV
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