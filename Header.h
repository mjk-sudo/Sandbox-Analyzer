#ifndef HEADER_H
#define HEADER_H

#include <filesystem>
#include <vector>
#include <chrono>
#include <ctime>
#include <string>
#include <map>
#include <mutex>

// ===================== STRUCTURES =====================

struct Base64String {
    std::string encoded;
    std::string decoded;
    bool isExecutable;
    bool isPDF;
    size_t position;  // Position in original file
};

struct FuzzyHashResult {
    std::string fuzzy_hash;
    int similarity_score;
    bool is_suspicious;
    std::string matched_pattern;
};

struct fileMetaData {
    std::string name;
    std::string path;
    std::string last_modified;
    uintmax_t size;
    bool read;
    bool write;
    bool directory;
    bool Regular;
    std::string extension;
    std::string creation_time;
};

struct AnalysisResult {
    std::string filename;
    std::string filepath;
    std::string sha256_hash;
    FuzzyHashResult fuzzy_result;
    std::vector<Base64String> base64_findings;
    fileMetaData metadata;
    std::string detected_type;
    bool extension_matches;
    bool is_malicious;
    int threat_score;  // 0-100
    std::string threat_level;  // "Safe", "Low", "Medium", "High", "Critical"
    std::string timestamp;
};

struct QuarantineEntry {
    std::string original_path;
    std::string quarantine_path;
    std::string reason;
    std::string timestamp;
    std::string hash;
};

// ===================== CONSTANTS =====================

const std::string base64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+";

// ===================== BASE64 FUNCTION DECLARATIONS =====================

std::string readFile(const std::string& filename);
std::string readFileSafe(const std::string& filename, size_t maxSize = 100 * 1024 * 1024); // 100MB limit
bool checkMZ(const std::string& str);
bool checkPDF(const std::string& str);
bool checkELF(const std::string& str);
bool isValidBase64(const std::string& str);
std::string decodeBase64(const std::string& encoded);
std::vector<Base64String> extractBase64(const std::string& content);
void printBase64Results(const std::vector<Base64String>& results);
std::string analyzeBase64Content(const std::string& decoded);

// ===================== HASH FUNCTION DECLARATIONS =====================

std::string generate_fuzzy_hash(const std::filesystem::path& filepath);
int calculate_similarity(const std::string& hash1, const std::string& hash2);
FuzzyHashResult check_fuzzy_hash(const std::string& file_fuzzy_hash, const std::filesystem::path& known_fuzzy_path);
std::string calculate_sha256(const std::filesystem::path& filepath);
std::string calculate_md5(const std::filesystem::path& filepath);
bool compare_hash(const std::string FileHash, const std::filesystem::path& known_hashes_path);

// ===================== METADATA FUNCTION DECLARATIONS =====================

std::string fileTimeToString(std::filesystem::file_time_type ftime);
void print(fileMetaData data);
fileMetaData getMetaData(const std::filesystem::path& filepath);
std::string validateFileType(const std::string& filepath);
std::string getCreationTime(const std::filesystem::path& filepath);

// ===================== FILE MONITORING DECLARATIONS =====================

void takeSnapshot(const std::filesystem::path& specificFile);
void detectChanges();
void monitorFileRealtime(const std::filesystem::path& filepath, int durationSeconds);
void stopMonitoring();

// ===================== QUARANTINE SYSTEM DECLARATIONS =====================

bool quarantineFile(const std::string& filepath, const std::string& reason);
bool restoreFromQuarantine(const std::string& quarantine_id);
std::vector<QuarantineEntry> listQuarantinedFiles();
bool deleteFromQuarantine(const std::string& quarantine_id);

// ===================== ANALYSIS FUNCTION DECLARATIONS =====================

int calculateThreatScore(const AnalysisResult& result);
std::string getThreatLevel(int score);
AnalysisResult performFullAnalysis(const std::string& filepath);
void saveAnalysisToDatabase(const AnalysisResult& result);
std::vector<AnalysisResult> getAnalysisHistory(int limit = 10);

// ===================== REPORT GENERATION DECLARATIONS =====================

std::string generateHTMLReport(const AnalysisResult& result);
std::string generateJSONReport(const AnalysisResult& result);
std::string generateTextReport(const AnalysisResult& result);
bool exportReport(const AnalysisResult& result, const std::string& format);

// ===================== UTILITY FUNCTION DECLARATIONS =====================

std::string getCurrentTimestamp();
std::string formatFileSize(uintmax_t size);
bool createDirectory(const std::string& path);
bool fileExists(const std::string& path);
std::string getFileExtension(const std::string& filepath);
std::string sanitizeFilename(const std::string& filename);
std::filesystem::path get_app_directory();

// ===================== ADVANCED ANALYSIS DECLARATIONS =====================

std::vector<std::string> extractStrings(const std::filesystem::path& filepath, size_t minLength = 4);
std::vector<std::string> findSuspiciousPatterns(const std::string& content);
bool containsShellcode(const std::string& content);
int calculateEntropy(const std::string& data);
std::map<std::string, int> analyzeImports(const std::filesystem::path& filepath);

// ===================== GLOBAL STATE =====================

extern std::mutex g_monitorMutex;
extern bool g_monitoringActive;

#endif