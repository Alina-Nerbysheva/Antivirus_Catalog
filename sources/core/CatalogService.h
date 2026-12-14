#ifndef CATALOG_SERVICE_H
#define CATALOG_SERVICE_H

#include "BinaryStorage.h"
#include "Record.h"

#include <cstddef>
#include <string>
#include <vector>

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

vector<AntivirusRecord> sortRecords(vector<AntivirusRecord> items, int sortField, bool ascending);
vector<AntivirusRecord> filterRecords(const vector<AntivirusRecord>& items, const FilterParams& params);

int daysSinceDate(const string& dateStr);
bool isOutdated(const AntivirusRecord& rec, int maxAgeDays = 365);

size_t exportHighRateCom(BinaryStorage& mainStorage, BinaryStorage& filteredStorage);
size_t exportToCsv(const string& filePath, const vector<AntivirusRecord>& items);
size_t importFromCsv(const string& filePath, BinaryStorage& mainStorage, vector<string>* errors = nullptr);

StatsInfo calcStats(const vector<AntivirusRecord>& items, int maxAgeDays = 365);

#endif