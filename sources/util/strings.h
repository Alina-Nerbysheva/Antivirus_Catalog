#ifndef STRINGS_H
#define STRINGS_H

#include <cctype>
#include <string>
#include <vector>

using namespace std;

inline string lowerCopy(string str) {
    for (auto& c : str) c = (char)tolower((unsigned char)c);
    return str;
}

inline string joinBySemicolon(const vector<string>& items) {
    string res;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) res += ';';
        res += items[i];
    }
    return res;
}

inline vector<string> splitBySemicolon(const string& str) {
    vector<string> res;
    string cur;
    for (char c : str) {
        if (c == ';') {
            if (!cur.empty()) { res.push_back(cur); cur.clear(); }
        } else cur.push_back(c);
    }
    if (!cur.empty()) res.push_back(cur);
    return res;
}

inline string joinByComma(const vector<string>& items) {
    string res;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) res += ',';
        res += items[i];
    }
    return res;
}

inline vector<string> splitByComma(const string& str) {
    vector<string> res;
    string cur;
    for (char c : str) {
        if (c == ',') {
            if (!cur.empty()) { res.push_back(cur); cur.clear(); }
        } else cur.push_back(c);
    }
    if (!cur.empty()) res.push_back(cur);
    return res;
}

#endif