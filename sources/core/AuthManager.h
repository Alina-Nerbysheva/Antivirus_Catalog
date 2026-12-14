#ifndef AUTH_MANAGER_H
#define AUTH_MANAGER_H

#include <cstdint>
#include <string>
#include <vector>

using namespace std;

const int MAX_LOGIN_LEN = 32;

struct UserCredentials {
    char login[MAX_LOGIN_LEN];
    uint64_t salt;
    uint64_t passwordHash;
};

class AuthManager {
public:
    explicit AuthManager(string filePath);

    bool isInitialized() const;
    void registerUser(const string& login, const string& password);
    bool verifyLogin(const string& login, const string& password) const;
    void changePassword(const string& login, const string& oldPassword, const string& newPassword);

private:
    vector<UserCredentials> readUsers() const;
    void writeUsers(const vector<UserCredentials>& users) const;
    uint64_t makeSalt() const;
    uint64_t hashPassword(const string& password, uint64_t salt) const;

    string authFilePath;
};

#endif