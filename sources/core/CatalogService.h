#ifndef CATALOG_SERVICE_H
#define CATALOG_SERVICE_H

#include "BinaryStorage.h"
#include "Record.h"

#include <cstddef>
#include <string>
#include <vector>
#include <functional>

using namespace std;

enum SortField {
    SORT_BY_NAME = 0,
    SORT_BY_VENDOR = 1,
    SORT_BY_VERSION = 2,
    SORT_BY_UPDATE_DATE = 3,
    SORT_BY_LICENSE = 4,
    SORT_BY_YEAR = 5,
    SORT_BY_RATING = 6
};

struct FilterParams {
    int licenseType;
    int minYear;
    double minRating;
    string platform;
    string tag; 
};

struct StatsInfo {
    size_t totalCount;
    size_t commercialCount;
    size_t freeCount;
    size_t freemiumCount;
    size_t outdatedCount;

    double avgCommercialRating;
    double avgFreeRating;
    double avgFreemiumRating;

    string latestUpdateDate;

    bool hasTopRecord;
    AntivirusRecord topRecord;
};

struct BatchImportResult {
    size_t filesProcessed = 0;
    size_t recordsImported = 0;
    size_t recordsSkipped = 0;
    vector<string> errors;
};

struct FieldMismatch {
    string field;
    string ourValue;
    string refValue;
};

struct RecordMismatch {
    string name;
    string vendor;
    string version;
    vector<FieldMismatch> fields;
};

struct VerificationReport {
    size_t totalChecked = 0;
    size_t matched = 0;
    vector<RecordMismatch> mismatches; // есть у нас, расходится с эталоном
    vector<string> missingInReference; // есть у нас, нет в эталоне
    vector<string> missingInCatalog; // есть в эталоне, нет у нас
};

VerificationReport verifyAgainstReference(const vector<AntivirusRecord>& ours, const vector<AntivirusRecord>& reference);

BatchImportResult importFolder(const string& folderPath, BinaryStorage& mainStorage, const function<void(int, int)>& progress = {});

vector<AntivirusRecord> sortRecords(vector<AntivirusRecord> items, int sortField, bool ascending);
vector<AntivirusRecord> filterRecords(const vector<AntivirusRecord>& items, const FilterParams& params);

int daysSinceDate(const string& dateStr);
bool isOutdated(const AntivirusRecord& rec, int maxAgeDays = 365);

size_t exportHighRateCom(BinaryStorage& mainStorage, BinaryStorage& filteredStorage);
size_t exportToCsv(const string& filePath, const vector<AntivirusRecord>& items);
size_t importFromCsv(const string& filePath, BinaryStorage& mainStorage, vector<string>* errors = nullptr);

StatsInfo calcStats(const vector<AntivirusRecord>& items, int maxAgeDays = 365);

#endif