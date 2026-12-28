#ifndef AUTH_MANAGER_H
#define AUTH_MANAGER_H

#include <cstdint>
#include <string>
#include <vector>

using namespace std;

const int MAX_LOGIN_LEN = 32;
const int SALT_LEN = 16;
const int HASH_LEN = 32;
const int PBKDF2_ITERATIONS = 600000;

enum UserRole {
    READER = 0,
    ADMIN = 1
};

struct UserCredentials {
    char login[MAX_LOGIN_LEN];
    uint8_t salt[SALT_LEN];
    uint8_t passwordHash[HASH_LEN];
    int role;
};

class AuthManager {
private:
    vector<UserCredentials> readUsers() const;
    void writeUsers(const vector<UserCredentials>& users) const;
    void makeSalt(uint8_t out[SALT_LEN]) const;
    void hashPassword(const string& password, const uint8_t salt[SALT_LEN], uint8_t out[HASH_LEN]) const;

    string authFilePath;

public:
    explicit AuthManager(string filePath);

    bool isInitialized() const;
    void registerUser(const string& login, const string& password, int role = READER);

    bool verifyLogin(const string& login, const string& password) const;
    int getRole(const string& login) const;
    void changePassword(const string& login, const string& oldPassword, const string& newPassword);
};

#endif