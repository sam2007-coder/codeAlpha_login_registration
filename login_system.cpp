#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <string>

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

using namespace std;

const string DB_FILE = "users.db";  // one line per user: username:salt:hash
const int ITERATIONS = 100000;      // makes password guessing slower

// ---------- SHA-256 ----------
static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

string sha256(string msg) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

    uint64_t bits = static_cast<uint64_t>(msg.size()) * 8;
    msg += static_cast<char>(0x80);
    while (msg.size() % 64 != 56) msg += '\0';
    for (int i = 7; i >= 0; i--) msg += static_cast<char>((bits >> (i * 8)) & 0xff);

    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = 0;
            for (int j = 0; j < 4; j++)
                w[i] = (w[i] << 8) | static_cast<unsigned char>(msg[off + i * 4 + j]);
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], k=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t t1 = k + (rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
            uint32_t t2 = (rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)) + ((a & b) ^ (a & c) ^ (b & c));
            k = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=k;
    }

    string out;  // 32 raw bytes
    for (int i = 0; i < 8; i++)
        for (int s = 24; s >= 0; s -= 8) out += static_cast<char>((h[i] >> s) & 0xff);
    return out;
}

string toHex(const string &data) {
    const char *digits = "0123456789abcdef";
    string out;
    for (unsigned char c : data) {
        out += digits[c >> 4];
        out += digits[c & 15];
    }
    return out;
}

// PBKDF2-HMAC-SHA256 (passwords are at most 64 bytes, the SHA-256 block size)
string hashPassword(const string &password, const string &salt) {
    string inner(64, 0x36), outer(64, 0x5c);
    for (size_t i = 0; i < password.size(); i++) {
        inner[i] ^= password[i];
        outer[i] ^= password[i];
    }
    string u = sha256(outer + sha256(inner + salt + string("\0\0\0\1", 4)));
    string result = u;
    for (int i = 1; i < ITERATIONS; i++) {
        u = sha256(outer + sha256(inner + u));
        for (int j = 0; j < 32; j++) result[j] ^= u[j];
    }
    return toHex(result);
}

string makeSalt() {
    random_device rd;
    string salt;
    for (int i = 0; i < 16; i++) salt += static_cast<char>(rd() & 0xff);
    return toHex(salt);
}

// ---------- Input ----------
string readLine(const string &prompt) {
    cout << prompt << flush;
    string line;
    if (!getline(cin, line)) {
        cout << "\nGoodbye.\n";
        exit(0);
    }
    return line;
}

// Shows * (Windows) or nothing (Linux/macOS) while typing
string readPassword(const string &prompt) {
#ifdef _WIN32
    if (!_isatty(0)) return readLine(prompt);
    cout << prompt << flush;
    string pw;
    int ch;
    while ((ch = _getch()) != '\r') {
        if (ch == '\b') {
            if (!pw.empty()) { pw.pop_back(); cout << "\b \b"; }
        } else if (ch >= 32) {
            pw += static_cast<char>(ch);
            cout << '*';
        }
    }
    cout << '\n';
    return pw;
#else
    if (!isatty(STDIN_FILENO)) return readLine(prompt);
    termios oldSettings, hidden;
    tcgetattr(STDIN_FILENO, &oldSettings);
    hidden = oldSettings;
    hidden.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &hidden);
    string pw = readLine(prompt);
    tcsetattr(STDIN_FILENO, TCSANOW, &oldSettings);
    cout << '\n';
    return pw;
#endif
}

// ---------- Validation and storage ----------
string toLower(string s) {
    for (char &c : s) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    return s;
}

bool validUsername(const string &name) {
    if (name.size() < 3 || name.size() > 20) return false;
    for (unsigned char c : name)
        if (!isalnum(c) && c != '_') return false;
    return true;
}

bool validPassword(const string &pw) {
    if (pw.size() < 8 || pw.size() > 64) return false;
    bool letter = false, digit = false;
    for (unsigned char c : pw) {
        if (isalpha(c)) letter = true;
        if (isdigit(c)) digit = true;
    }
    return letter && digit;
}

bool findUser(const string &name, string &salt, string &hash) {
    ifstream file(DB_FILE);
    string line;
    while (getline(file, line)) {
        istringstream row(line);
        string user;
        if (getline(row, user, ':') && user == name &&
            getline(row, salt, ':') && getline(row, hash))
            return true;
    }
    return false;
}

// ---------- Features ----------
void registerUser() {
    string name = toLower(readLine("Choose a username: "));
    if (!validUsername(name)) {
        cout << "Error: username must be 3-20 letters, digits or underscores.\n";
        return;
    }
    string salt, hash;
    if (findUser(name, salt, hash)) {
        cout << "Error: that username is already taken.\n";
        return;
    }
    string pw = readPassword("Choose a password: ");
    if (!validPassword(pw)) {
        cout << "Error: password must be 8-64 characters with a letter and a digit.\n";
        return;
    }
    if (readPassword("Confirm password: ") != pw) {
        cout << "Error: passwords do not match.\n";
        return;
    }

    salt = makeSalt();
    ofstream file(DB_FILE, ios::app);
    file << name << ':' << salt << ':' << hashPassword(pw, salt) << '\n';
    file.flush();
    if (!file) {
        cout << "Error: could not save your account.\n";
        return;
    }
    cout << "Registration successful!\n";
}

void loginUser() {
    string name = toLower(readLine("Username: "));
    string pw = readPassword("Password: ");
    string salt, hash;

    // Same message for both failures, so it does not reveal which usernames exist
    if (!validUsername(name) || pw.size() > 64 || !findUser(name, salt, hash) ||
        hashPassword(pw, salt) != hash) {
        cout << "Error: invalid username or password.\n";
        return;
    }
    cout << "Login successful. Welcome, " << name << "!\n";
}

int main() {
    while (true) {
        cout << "\n1. Register\n2. Login\n3. Exit\n";
        string choice = readLine("Choose an option: ");
        if (choice == "1") registerUser();
        else if (choice == "2") loginUser();
        else if (choice == "3") break;
        else cout << "Error: please enter 1, 2 or 3.\n";
    }
    cout << "Goodbye.\n";
    return 0;
}
