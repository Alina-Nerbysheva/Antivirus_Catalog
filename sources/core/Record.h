#ifndef RECORD_H
#define RECORD_H

#include <string>
#include <vector>
#include <cstdint>

using namespace std;

const int MAX_NAME_LEN = 64;
const int MAX_VENDOR_LEN = 64;
const int MAX_VERSION_LEN = 24;
const int MAX_DATE_LEN = 16;
const int MIN_YEAR = 1985;
const int MAX_YEAR = 2026;
const double MIN_SCORE = 0.0;
const double MAX_SCORE = 10.0;
const int MAX_URL_LEN = 256;
const int MAX_NOTES_LEN = 512;
const int MAX_PLATFORMS_LEN = 128; // Windows, Linux, macOS
const int MAX_TAGS_LEN = 256; // бесплатный, для игр, корпоративный

struct AntivirusData {
    char name[MAX_NAME_LEN];
    char vendor[MAX_VENDOR_LEN];
    char version[MAX_VERSION_LEN];
    char updateDate[MAX_DATE_LEN];
    int licenseType; // 1 - коммерческая, 2 - бесплатная, 3 - условно-бесплатная
    int releaseYear;
    uint8_t isActive;

    double scoreProtection;
    double scorePerformance;
    double scoreFeatures;
    double scoreFalsePos;

    char url[MAX_URL_LEN]; // сайт разработчика
    char notes[MAX_NOTES_LEN]; // заметка пользователя
    char platforms[MAX_PLATFORMS_LEN];
    char tags[MAX_TAGS_LEN];
};

class AntivirusRecord {
private:
    AntivirusData data;

public:
    AntivirusRecord();
    AntivirusRecord(string name, string vendor, string version, string updateDate, int licenseType, int releaseYear, double scoreProtection,
        double scorePerformance, double scoreFeatures, double scoreFalsePos, bool isActive = true);

    static AntivirusRecord fromRaw(const AntivirusData& raw);
    AntivirusData raw() const;

    void validate() const;
    
    string getName() const;
    string getVendor() const;
    string getVersion() const;
    string getUpdateDate() const;
    int getLicenseType() const;
    int getReleaseYear() const;
    bool getIsActive() const;
    
    vector<string> getTags() const;
    vector<string> getPlatforms() const;
    string getUrl() const;
    string getNotes() const;

    void setUrl(const string& value);
    void setNotes(const string& value);
    void setPlatforms(const vector<string>& values);
    void setTags(const vector<string>& values);

    double getScoreProtection() const;
    double getScorePerformance() const;
    double getScoreFeatures() const;
    double getScoreFalsePos() const;

    double calculateTotalRating() const;
    static string licenseTypeToString(int code);
    
    static bool isValidDateString(const string& date);
};

#endif