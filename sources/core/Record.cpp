#include "Record.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <stdexcept>

using namespace std;

static string trimStr(const string& str) {
    size_t start = 0;
    while (start < str.size() && (str[start] == ' ' || str[start] == '\t' || str[start] == '\n' || str[start] == '\r')) {
        start++;
    }
    size_t end = str.size();
    while (end > start && (str[end - 1] == ' ' || str[end - 1] == '\t' || str[end - 1] == '\n' || str[end - 1] == '\r')) {
        end--;
    }
    return str.substr(start, end - start);
}

static bool isValidDate(const string& date) {
    if (date.size() != 10 || date[4] != '-' || date[7] != '-') {
        return false;
    }
    for (size_t i = 0; i < date.size(); i++) {
        if (i == 4 || i == 7) continue;
        if (date[i] < '0' || date[i] > '9') return false;
    }
    int month = (date[5] - '0') * 10 + (date[6] - '0');
    int day = (date[8] - '0') * 10 + (date[9] - '0');
    return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

static bool isValidScore(double x) {
    return !isnan(x) && x >= MIN_SCORE && x <= MAX_SCORE;
}

static void copyText(char* place, int placeSize, const string& source) {
    memset(place, 0, placeSize);
    int len = (int)min<size_t>(source.size(), (size_t)(placeSize - 1));
    for (int i = 0; i < len; i++) {
        place[i] = source[i];
    }
    place[len] = '\0';
}

AntivirusRecord::AntivirusRecord() {
    memset(&data, 0, sizeof(data));
    copyText(data.version, MAX_VERSION_LEN, "1.0");
    copyText(data.updateDate, MAX_DATE_LEN, "2026-01-01");
    data.licenseType = 1;
    data.releaseYear = 2026;
    data.isActive = true;
    data.scoreProtection = 8.0;
    data.scorePerformance = 8.0;
    data.scoreFeatures = 8.0;
    data.scoreFalsePos = 8.0;
}

AntivirusRecord::AntivirusRecord(string name, string vendor, string version, string updateDate, int licenseType, int releaseYear, double scoreProtection,
        double scorePerformance, double scoreFeatures, double scoreFalsePos, bool isActive) {
    memset(&data, 0, sizeof(data));
    copyText(data.name, MAX_NAME_LEN, trimStr(name));
    copyText(data.vendor, MAX_VENDOR_LEN, trimStr(vendor));
    copyText(data.version, MAX_VERSION_LEN, trimStr(version));
    copyText(data.updateDate, MAX_DATE_LEN, trimStr(updateDate));
    data.licenseType = licenseType;
    data.releaseYear = releaseYear;
    data.isActive = isActive;
    data.scoreProtection = scoreProtection;
    data.scorePerformance = scorePerformance;
    data.scoreFeatures = scoreFeatures;
    data.scoreFalsePos = scoreFalsePos;
    validate();
}

AntivirusRecord AntivirusRecord::fromRaw(const AntivirusData& raw) {
    AntivirusRecord rec;
    rec.data = raw;
    rec.data.name[MAX_NAME_LEN - 1] = '\0';
    rec.data.vendor[MAX_VENDOR_LEN - 1] = '\0';
    rec.data.version[MAX_VERSION_LEN - 1] = '\0';
    rec.data.updateDate[MAX_DATE_LEN - 1] = '\0';
    rec.validate();
    return rec;
}

AntivirusData AntivirusRecord::raw() const {
    return data;
}

void AntivirusRecord::validate() const {
    string name = trimStr(string(data.name));
    string vendor = trimStr(string(data.vendor));
    string ver = trimStr(string(data.version));
    string upd = trimStr(string(data.updateDate));

    if (name.empty() || name.size() > 50) {
        throw runtime_error("Ошибка данных: название должно быть от 1 до 50 символов.");
    }
    if (vendor.empty() || vendor.size() > 50) {
        throw runtime_error("Ошибка данных: разработчик должен быть от 1 до 50 символов.");
    }
    if (ver.empty() || ver.size() > 20) {
        throw runtime_error("Ошибка данных: версия должна быть от 1 до 20 символов.");
    }
    if (!isValidDate(upd)) {
        throw runtime_error("Ошибка данных: дата обновления должна быть в формате ГГГГ-ММ-ДД.");
    }
    if (data.licenseType < 1 || data.licenseType > 3) {
        throw runtime_error("Ошибка данных: тип лицензии должен быть от 1 до 3.");
    }
    if (data.releaseYear < MIN_YEAR || data.releaseYear > MAX_YEAR) {
        throw runtime_error("Ошибка данных: год выпуска должен быть от 1985 до 2026.");
    }
    if (!isValidScore(data.scoreProtection) || !isValidScore(data.scorePerformance) ||
        !isValidScore(data.scoreFeatures) || !isValidScore(data.scoreFalsePos)) {
        throw runtime_error("Ошибка данных: оценки должны быть от 0.0 до 10.0.");
    }
}

string AntivirusRecord::getName() const { return string(data.name); }
string AntivirusRecord::getVendor() const { return string(data.vendor); }
string AntivirusRecord::getVersion() const { return string(data.version); }
string AntivirusRecord::getUpdateDate() const { return string(data.updateDate); }
int AntivirusRecord::getLicenseType() const { return data.licenseType; }
int AntivirusRecord::getReleaseYear() const { return data.releaseYear; }
bool AntivirusRecord::getIsActive() const { return data.isActive; }

double AntivirusRecord::getScoreProtection() const { return data.scoreProtection; }
double AntivirusRecord::getScorePerformance() const { return data.scorePerformance; }
double AntivirusRecord::getScoreFeatures() const { return data.scoreFeatures; }
double AntivirusRecord::getScoreFalsePos() const { return data.scoreFalsePos; }

// автоматический расчет
double AntivirusRecord::calculateTotalRating() const {
    double priceScore = 5.0;
    if (data.licenseType == 2) priceScore = 10.0;
    else if (data.licenseType == 3) priceScore = 7.0;

    double total = data.scoreProtection * 0.40 + data.scorePerformance * 0.20 + data.scoreFeatures * 0.20 + 
        data.scoreFalsePos * 0.10 + priceScore * 0.10;

    return round(total * 10.0) / 10.0;
}

string AntivirusRecord::licenseTypeToString(int code) {
    if (code == 1) return "Коммерческая";
    if (code == 2) return "Бесплатная";
    if (code == 3) return "Условно-бесплатная";
    return "Неизвестно";
}