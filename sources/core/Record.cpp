#include "Record.h"
#include "util/strings.h"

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

static bool isValidScore(double x) {
    return !isnan(x) && x >= MIN_SCORE && x <= MAX_SCORE;
}

static void copyText(char* place, int placeSize, const string& source) {
    memset(place, 0, placeSize);
    int len = (int)min<size_t>(source.size(), (size_t)(placeSize - 1));
    for (int i = 0; i < len; ++i) {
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
    data = AntivirusData{};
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
    rec.data.url[MAX_URL_LEN - 1] = '\0';
    rec.data.notes[MAX_NOTES_LEN - 1] = '\0';
    rec.data.platforms[MAX_PLATFORMS_LEN - 1] = '\0';
    rec.data.tags[MAX_TAGS_LEN - 1] = '\0';
    rec.validate();
    return rec;
}

AntivirusData AntivirusRecord::raw() const {
    return data;
}

bool AntivirusRecord::isValidDateString(const string& date) {
    if (date.size() != 10 || date[4] != '-' || date[7] != '-') return false;
    for (size_t i = 0; i < date.size(); ++i) {
        if (i == 4 || i == 7) continue;
        if (date[i] < '0' || date[i] > '9') return false;
    }
    int year = (date[0] - '0') * 1000 + (date[1] - '0') * 100 + (date[2] - '0') * 10   + (date[3] - '0');
    int month = (date[5] - '0') * 10 + (date[6] - '0');
    int day = (date[8] - '0') * 10 + (date[9] - '0');

    if (year < MIN_YEAR || year > MAX_YEAR) return false;

    if (month < 1 || month > 12) return false;
    if (day < 1) return false;

    static const int daysInMonth[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int maxDay = daysInMonth[month - 1];

    bool isLeap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    if (month == 2 && isLeap) maxDay = 29;

    return day <= maxDay;
}

void AntivirusRecord::validate() const {
    string name = trimStr(string(data.name));
    string vendor = trimStr(string(data.vendor));
    string ver = trimStr(string(data.version));
    string upd = trimStr(string(data.updateDate));

    if (name.empty() || name.size() > 50) {
        throw runtime_error("Ошибка: Название должно быть от 1 до 50 символов");
    }
    if (vendor.empty() || vendor.size() > 50) {
        throw runtime_error("Ошибка: Разработчик должен быть от 1 до 50 символов");
    }
    if (ver.empty() || ver.size() > 20) {
        throw runtime_error("Ошибка: Версия должна быть от 1 до 20 символов");
    }
    if (!isValidDateString(upd)) {
    throw runtime_error("Ошибка: Дата обновления должна быть существующей датой в формате ГГГГ-ММ-ДД (год " + to_string(MIN_YEAR) + ".." + to_string(MAX_YEAR) + ")");
    }
    if (data.licenseType < 1 || data.licenseType > 3) {
        throw runtime_error("Ошибка: Тип лицензии должен быть от 1 до 3");
    }
    if (data.releaseYear < MIN_YEAR || data.releaseYear > MAX_YEAR) {
        throw runtime_error("Ошибка: Год выпуска должен быть от 1985 до 2026");
    }
    if (!isValidScore(data.scoreProtection) || !isValidScore(data.scorePerformance) || !isValidScore(data.scoreFeatures) || !isValidScore(data.scoreFalsePos)) {
        throw runtime_error("Ошибка: Оценки должны быть от 0.0 до 10.0");
    }
    string url = trimStr(string(data.url));
    if (!url.empty() && url.rfind("http://", 0) != 0 && url.rfind("https://", 0) != 0) {
        throw runtime_error("Ошибка: URL должен начинаться с http:// или https://");
    }
    if (url.size() >= MAX_URL_LEN) {
        throw runtime_error("Ошибка: URL слишком длинный");
    }
    string notes = trimStr(string(data.notes));
    if (notes.size() >= MAX_NOTES_LEN) {
        throw runtime_error("Ошибка: Заметка слишком длинная");
    }
    vector<string> platforms = splitBySemicolon(string(data.platforms)); // проверяем что каждое значение из известного списка
    for (const auto& p : platforms) {
        if (p != "Windows" && p != "Linux" && p != "macOS") {
            throw runtime_error("Ошибка: Платформа должна быть Windows, Linux или macOS, получено: " + p);
        }
    }
    vector<string> tags = splitBySemicolon(string(data.tags));
    for (const auto& t : tags) {
        if (t.size() > 30) {
            throw runtime_error("Ошибка: Тег слишком длинный (макс. 30 символов)");
        }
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

    double total = data.scoreProtection * 0.40 + data.scorePerformance * 0.20 + data.scoreFeatures * 0.20 + data.scoreFalsePos * 0.10 + priceScore * 0.10;

    return round(total * 10.0) / 10.0;
}

string AntivirusRecord::licenseTypeToString(int code) {
    if (code == 1) return "Коммерческая";
    if (code == 2) return "Бесплатная";
    if (code == 3) return "Условно-бесплатная";
    return "Неизвестно";
}

string AntivirusRecord::getUrl() const { return string(data.url); }
string AntivirusRecord::getNotes() const { return string(data.notes); }
vector<string> AntivirusRecord::getPlatforms() const { return splitBySemicolon(string(data.platforms)); }
vector<string> AntivirusRecord::getTags() const { return splitBySemicolon(string(data.tags)); }

void AntivirusRecord::setUrl(const string& value) {
    copyText(data.url, MAX_URL_LEN, trimStr(value));
}

void AntivirusRecord::setNotes(const string& value) {
    copyText(data.notes, MAX_NOTES_LEN, trimStr(value));
}

void AntivirusRecord::setPlatforms(const vector<string>& values) {
    copyText(data.platforms, MAX_PLATFORMS_LEN, joinBySemicolon(values));
}

void AntivirusRecord::setTags(const vector<string>& values) {
    copyText(data.tags, MAX_TAGS_LEN, joinBySemicolon(values));
}