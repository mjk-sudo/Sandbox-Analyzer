#pragma warning(disable : 4996)
#include "header.h"
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <shellapi.h>
#include <iostream>
#include <iomanip>
#include <string>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <vector>
#include <cstdlib>
#include <chrono>
#include <ctime>
#include <thread>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "msimg32.lib")
#pragma comment(linker, "/SUBSYSTEM:WINDOWS")

// Link visual styles for modern common controls
#pragma comment(linker,"\"/manifestdependency:type='win32' \
name='Microsoft.Windows.Common-Controls' version='6.0.0.0' \
processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

using namespace std;
namespace fs = std::filesystem;

// ==================== COLOR SCHEME (Slate Dark Theme) ====================
#define COLOR_BG RGB(15, 23, 42)          // Slate 900
#define COLOR_PANEL RGB(30, 41, 59)        // Slate 800
#define COLOR_ACCENT RGB(99, 102, 241)     // Indigo 500
#define COLOR_SUCCESS RGB(34, 197, 94)     // Green 500
#define COLOR_WARNING RGB(234, 179, 8)     // Yellow 500
#define COLOR_DANGER RGB(239, 68, 68)      // Red 500
#define COLOR_TEXT_LIGHT RGB(241, 245, 249) // Slate 100
#define COLOR_TEXT_MUTED RGB(148, 163, 184) // Slate 400

// Legacy macros for compatibility with analysis updates
#define COLOR_PRIMARY COLOR_ACCENT
#define COLOR_SECONDARY COLOR_PANEL

// ==================== GLOBAL VARIABLES ====================
HWND g_hMainWindow = NULL;
HWND g_hFilePathEdit = NULL;
HWND g_hAnalyzeButton = NULL;
HWND g_hBrowseButton = NULL;
HWND g_hClearButton = NULL;
HWND g_hOutputTextBox = NULL;
HWND g_hProgressBar = NULL;
HWND g_hStatusLabel = NULL;
HWND g_hFileInfoGroup = NULL;
HWND g_hFileNameLabel = NULL;
HWND g_hFileSizeLabel = NULL;
HWND g_hFileTypeLabel = NULL;
HWND g_hThreatLevelLabel = NULL;
HWND g_hOpenReportButton = NULL;
HWND g_hOpenFolderButton = NULL;
HWND g_hAboutButton = NULL;
HWND g_hHistoryList = NULL;
HWND g_hQuarantineButton = NULL;
HWND g_hMonitorButton = NULL;

HWND g_hTitleLabel = NULL;
HWND g_hSubtitleLabel = NULL;
HWND g_hFooterLabel = NULL;
HWND g_hOutputLabel = NULL;

// Control IDs
const int ID_BROWSE_BUTTON = 1001;
const int ID_ANALYZE_BUTTON = 1002;
const int ID_FILEPATH_EDIT = 1003;
const int ID_OUTPUT_TEXTBOX = 1004;
const int ID_PROGRESS_BAR = 1005;
const int ID_STATUS_LABEL = 1006;
const int ID_CLEAR_BUTTON = 1007;
const int ID_FILE_INFO_GROUP = 1008;
const int ID_FILE_NAME_LABEL = 1009;
const int ID_FILE_SIZE_LABEL = 1010;
const int ID_FILE_TYPE_LABEL = 1011;
const int ID_THREAT_LEVEL_LABEL = 1012;
const int ID_OPEN_REPORT_BUTTON = 1013;
const int ID_OPEN_FOLDER_BUTTON = 1014;
const int ID_ABOUT_BUTTON = 1015;
const int ID_HISTORY_LIST = 1016;
const int ID_QUARANTINE_BUTTON = 1017;
const int ID_MONITOR_BUTTON = 1018;

string g_selectedFilePath = "";
string g_lastReportPath = "";
HFONT g_hFont = NULL;
HFONT g_hBoldFont = NULL;
HFONT g_hTitleFont = NULL;
HFONT g_hSmallFont = NULL;

HBRUSH g_hBgBrush = NULL;
HBRUSH g_hPanelBrush = NULL;
HBRUSH g_hDarkBrush = NULL;

COLORREF g_threatLevelColor = RGB(148, 163, 184); // Default to Slate 400 (Muted)
bool g_isAnalyzing = false;

// Forward declarations
LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
void BrowseForFile();
void StartAnalysis();
void ClearAll();
void OpenReport();
void OpenAnalysisFolder();
void ShowAbout();
void QuarantineFile();
void StartMonitoring();
void UpdateFileInfo(const string& filepath);
void UpdateThreatLevel(const string& level, COLORREF color);
void AppendText(const string& text);
void PerformAnalysis();
string generateHTMLReport(const string& filename, const string& fileHash,
    const FuzzyHashResult& fuzzyResult,
    const vector<Base64String>& base64Results,
    const fileMetaData& metadata,
    const string& detectedType,
    bool extensionMatch,
    bool isMalicious);

// ==================== UTILITY FUNCTIONS ====================

void UpdateFileInfo(const string& filepath) {
    if (filepath.empty() || !fs::exists(filepath)) {
        SetWindowTextA(g_hFileNameLabel, "File Name: -");
        SetWindowTextA(g_hFileSizeLabel, "File Size: -");
        SetWindowTextA(g_hFileTypeLabel, "File Type: -");
        return;
    }

    try {
        fs::path p(filepath);
        string filename = "File Name: " + p.filename().string();
        SetWindowTextA(g_hFileNameLabel, filename.c_str());

        uintmax_t size = fs::file_size(p);
        string filesize = "File Size: " + formatFileSize(size);
        SetWindowTextA(g_hFileSizeLabel, filesize.c_str());

        string detectedType = validateFileType(filepath);
        string filetype = "File Type: " + detectedType;
        SetWindowTextA(g_hFileTypeLabel, filetype.c_str());
    }
    catch (const exception& e) {
        SetWindowTextA(g_hFileNameLabel, "File Name: Error reading file");
        SetWindowTextA(g_hFileSizeLabel, "File Size: -");
        SetWindowTextA(g_hFileTypeLabel, "File Type: -");
    }
}

void UpdateThreatLevel(const string& level, COLORREF color) {
    string text = "Threat Level: " + level;
    SetWindowTextA(g_hThreatLevelLabel, text.c_str());
    InvalidateRect(g_hThreatLevelLabel, NULL, TRUE);
}

// HTML REPORT GENERATOR
string escapeHtml(const string& text) {
    string escaped;
    for (char c : text) {
        switch (c) {
        case '&': escaped += "&amp;"; break;
        case '<': escaped += "&lt;"; break;
        case '>': escaped += "&gt;"; break;
        case '"': escaped += "&quot;"; break;
        case '\'': escaped += "&#39;"; break;
        default: escaped += c;
        }
    }
    return escaped;
}

string generateHTMLReport(const string& filename, const string& fileHash,
    const FuzzyHashResult& fuzzyResult,
    const vector<Base64String>& base64Results,
    const fileMetaData& metadata,
    const string& detectedType,
    bool extensionMatch,
    bool isMalicious) {

    fs::path app_dir = get_app_directory();
    fs::path analysis_folder = app_dir / "Analysis_Data";
    createDirectory(analysis_folder.string());

    string timestamp = getCurrentTimestamp();
    for (char& c : timestamp) {
        if (c == ':' || c == ' ') c = '_';
    }

    fs::path reportPath = analysis_folder / (sanitizeFilename(fs::path(filename).filename().string()) + "_" + timestamp + "_report.html");

    try {
        ofstream htmlFile(reportPath.string());

        if (!htmlFile.is_open()) {
            MessageBoxA(g_hMainWindow, "Error creating HTML report!", "Error", MB_ICONERROR);
            return "";
        }

        htmlFile << R"(<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>File Analysis Report - )" << escapeHtml(fs::path(filename).filename().string()) << R"(</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(80deg, black , #764ba2 100%);
            padding: 20px;
            min-height: 100vh;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 20px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
            animation: slideIn 0.5s ease-out;
        }
        @keyframes slideIn {
            from { opacity: 0; transform: translateY(-20px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .header {
            background: linear-gradient( black 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            text-align: center;
        }
        .header h1 { font-size: 2.5em; margin-bottom: 10px; text-shadow: 2px 2px 4px rgba(0,0,0,0.2); }
        .header .subtitle { font-size: 1.1em; opacity: 0.9; }
        .header .timestamp { margin-top: 15px; font-size: 0.9em; opacity: 0.8; }
        .content { padding: 40px; }
        .section { margin-bottom: 40px; animation: fadeIn 0.6s ease-out; }
        @keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
        .section h2 {
            color: #667eea;
            font-size: 1.8em;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 3px solid #667eea;
        }
        .info-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
        }
        .info-box {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 10px;
            border-left: 4px solid #667eea;
        }
        .info-label {
            font-size: 0.85em;
            color: #666;
            margin-bottom: 5px;
            text-transform: uppercase;
            font-weight: 600;
        }
        .info-value {
            font-size: 1.1em;
            color: #333;
            font-weight: 500;
            word-break: break-all;
        }
        .status-box {
            padding: 20px;
            border-radius: 10px;
            margin: 20px 0;
            text-align: center;
            font-size: 1.3em;
            font-weight: 600;
        }
        .status-safe { background: #d4edda; color: #155724; border: 2px solid #28a745; }
        .status-warning { background: #fff3cd; color: #856404; border: 2px solid #ffc107; }
        .status-danger { background: #f8d7da; color: #721c24; border: 2px solid #dc3545; }
        .badge {
            display: inline-block;
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
            margin: 5px;
        }
        .badge-success { background: #28a745; color: white; }
        .badge-warning { background: #ffc107; color: #333; }
        .badge-danger { background: #dc3545; color: white; }
        .badge-info { background: #17a2b8; color: white; }
        .progress-container {
            background: #e9ecef;
            border-radius: 10px;
            height: 30px;
            overflow: hidden;
            margin: 10px 0;
        }
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, #667eea, #764ba2);
            transition: width 1s ease-out;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-weight: 600;
        }
        .code-block {
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 15px;
            border-radius: 8px;
            font-family: 'Consolas', 'Courier New', monospace;
            font-size: 0.9em;
            overflow-x: auto;
            margin: 10px 0;
        }
        .alert {
            padding: 15px 20px;
            border-radius: 8px;
            margin: 15px 0;
        }
        .alert-success { background: #d4edda; border-left: 4px solid #28a745; color: #155724; }
        .alert-warning { background: #fff3cd; border-left: 4px solid #ffc107; color: #856404; }
        .alert-danger { background: #f8d7da; border-left: 4px solid #dc3545; color: #721c24; }
        .alert-info { background: #d1ecf1; border-left: 4px solid #17a2b8; color: #0c5460; }
        .base64-item {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 10px;
            margin: 15px 0;
            border: 1px solid #dee2e6;
        }
        .base64-header {
            display: flex;
            align-items: center;
            gap: 15px;
            margin-bottom: 15px;
        }
        .footer {
            background: #2d3748;
            color: white;
            text-align: center;
            padding: 30px;
        }
        .footer p { margin: 5px 0; }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        th {
            background: #667eea;
            color: white;
            font-weight: 600;
        }
        tr:hover { background: #f5f5f5; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ File Analysis Report</h1>
            <p class="subtitle">Comprehensive Security Analysis</p>
            <p class="timestamp">Generated: )" << getCurrentTimestamp() << R"(</p>
        </div>
        
        <div class="content">)";

        // Threat Status
        htmlFile << R"(<div class="section">
                <h2>🎯 Threat Assessment</h2>)";

        if (isMalicious) {
            htmlFile << R"(<div class="status-box status-danger">
                    ⚠️ MALICIOUS FILE DETECTED
                </div>
                <div class="alert alert-danger">
                    <strong>CRITICAL:</strong> This file matched known malicious signatures. 
                    Immediate action required. Do not execute or open this file.
                </div>)";
        }
        else if (fuzzyResult.is_suspicious) {
            htmlFile << R"(<div class="status-box status-warning">
                    ⚠️ SUSPICIOUS FILE
                </div>
                <div class="alert alert-warning">
                    <strong>WARNING:</strong> This file shows suspicious characteristics. 
                    Proceed with caution.
                </div>)";
        }
        else {
            htmlFile << R"(<div class="status-box status-safe">
                    ✅ NO IMMEDIATE THREATS DETECTED
                </div>
                <div class="alert alert-success">
                    <strong>SAFE:</strong> No known malicious signatures found. 
                    However, always exercise caution with unknown files.
                </div>)";
        }
        htmlFile << R"(</div>)";

        // File Information
        htmlFile << R"(<div class="section">
                <h2>📄 File Information</h2>
                <div class="info-grid">
                    <div class="info-box">
                        <div class="info-label">File Name</div>
                        <div class="info-value">)" << escapeHtml(metadata.name) << R"(</div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">File Size</div>
                        <div class="info-value">)" << formatFileSize(metadata.size) << R"(</div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">File Path</div>
                        <div class="info-value">)" << escapeHtml(metadata.path) << R"(</div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">Last Modified</div>
                        <div class="info-value">)" << escapeHtml(metadata.last_modified) << R"(</div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">Extension</div>
                        <div class="info-value">)" << escapeHtml(metadata.extension.empty() ? "None" : metadata.extension) << R"(</div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">Detected Type</div>
                        <div class="info-value">)" << escapeHtml(detectedType) << R"(</div>
                    </div>
                </div>)";

        if (!extensionMatch) {
            htmlFile << R"(<div class="alert alert-warning">
                    <strong>⚠️ Type Mismatch:</strong> The file extension does not match the detected file type. 
                    This could indicate an attempt to disguise the file's true nature.
                </div>)";
        }
        else {
            htmlFile << R"(<div class="alert alert-success">
                    <strong>✅ Type Match:</strong> File extension matches the detected file type.
                </div>)";
        }

        htmlFile << R"(</div>)";

        // Hash Analysis
        htmlFile << R"(<div class="section">
                <h2>🔐 Hash Analysis</h2>
                <div class="info-box">
                    <div class="info-label">SHA-256 Hash</div>
                    <div class="code-block">)" << escapeHtml(fileHash) << R"(</div>
                </div>
                
                <h3 style="margin-top: 30px; color: #667eea;">Fuzzy Hash Analysis</h3>
                <div class="info-grid">
                    <div class="info-box">
                        <div class="info-label">Fuzzy Hash</div>
                        <div class="info-value">)" << escapeHtml(fuzzyResult.fuzzy_hash) << R"(</div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">Similarity Score</div>
                        <div class="progress-container">
                            <div class="progress-fill" style="width: )" << fuzzyResult.similarity_score << R"(%">
                                )" << fuzzyResult.similarity_score << R"(%
                            </div>
                        </div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">Matched Pattern</div>
                        <div class="info-value">)" << escapeHtml(fuzzyResult.matched_pattern) << R"(</div>
                    </div>
                    <div class="info-box">
                        <div class="info-label">Status</div>
                        <div class="info-value">)"
            << (fuzzyResult.is_suspicious ?
                R"(<span class="badge badge-warning">Suspicious</span>)" :
                R"(<span class="badge badge-success">Clean</span>)")
            << R"(</div>
                    </div>
                </div>
            </div>)";

        // Base64 Analysis
        htmlFile << R"(<div class="section">
                <h2>📊 Base64 Content Analysis</h2>
                <p style="margin-bottom: 20px;">Found <strong>)" << base64Results.size() << R"(</strong> Base64 encoded strings</p>)";

        if (base64Results.empty()) {
            htmlFile << R"(<div class="alert alert-info">
                    ℹ️ No Base64 encoded content detected in this file.
                </div>)";
        }
        else {
            for (size_t i = 0; i < base64Results.size(); i++) {
                htmlFile << R"(<div class="base64-item">
                        <div class="base64-header">
                            <div style="background:#667eea;color:white;width:40px;height:40px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:600;">)"
                    << (i + 1) << R"(</div>
                            <div>)";

                if (base64Results[i].isExecutable) {
                    htmlFile << R"(<span class="badge badge-danger">⚠️ EXECUTABLE</span>)";
                }
                if (base64Results[i].isPDF) {
                    htmlFile << R"(<span class="badge badge-warning">📄 PDF</span>)";
                }

                htmlFile << R"(</div>
                        </div>
                        <div class="info-label">Encoded Content (preview)</div>
                        <div class="code-block">)";

                string encoded = base64Results[i].encoded;
                if (encoded.length() > 200) {
                    htmlFile << escapeHtml(encoded.substr(0, 200)) << "...";
                }
                else {
                    htmlFile << escapeHtml(encoded);
                }

                htmlFile << R"(</div>
                        <div class="info-label">Length</div>
                        <div class="info-value">)" << base64Results[i].encoded.length() << R"( characters</div>)";

                if (base64Results[i].isExecutable) {
                    htmlFile << R"(<div class="alert alert-danger">
                            <strong>🚨 CRITICAL:</strong> This Base64 string decodes to an executable file (MZ header detected). 
                            This is highly suspicious and could be malware.
                        </div>)";
                }
                if (base64Results[i].isPDF) {
                    htmlFile << R"(<div class="alert alert-warning">
                            <strong>📄 PDF:</strong> This Base64 string decodes to a PDF document.
                        </div>)";
                }
                htmlFile << R"(</div>)";
            }
        }
        htmlFile << R"(</div>)";

        // Permissions
        htmlFile << R"(<div class="section">
                <h2>🔐 File Permissions</h2>
                <table>
                    <tr>
                        <th>Permission</th>
                        <th>Status</th>
                    </tr>
                    <tr>
                        <td>Readable</td>
                        <td>)" << (metadata.read ?
    R"(<span class="badge badge-success">✓ Yes</span>)" :
    R"(<span class="badge badge-danger">✗ No</span>)") << R"(</td>
                    </tr>
                    <tr>
                        <td>Writable</td>
                        <td>)" << (metadata.write ?
    R"(<span class="badge badge-success">✓ Yes</span>)" :
    R"(<span class="badge badge-danger">✗ No</span>)") << R"(</td>
                    </tr>
                    <tr>
                        <td>File Type</td>
                        <td>)" << (metadata.Regular ? "Regular File" :
    metadata.directory ? "Directory" : "Other") << R"(</td>
                    </tr>
                </table>
            </div>)";

        // Footer
        htmlFile << R"(</div>
        <div class="footer">
            <p><strong>🛡️ Advanced File Sandbox Analyzer</strong></p>
            <p>© 2026 | Professional Edition | For Security Analysis & Research Only</p>
            <p style="margin-top: 10px; font-size: 0.9em; opacity: 0.8;">
                This report is generated automatically. Always verify findings with additional tools.
            </p>
        </div>
    </div>
    
    <script>
        window.addEventListener('load', function() {
            const bars = document.querySelectorAll('.progress-fill');
            bars.forEach(bar => {
                const w = bar.style.width;
                bar.style.width = '0%';
                setTimeout(() => { bar.style.width = w; }, 100);
            });
        });
    </script>
</body>
</html>)";

        htmlFile.close();
        return reportPath.string();
    }
    catch (const exception& e) {
        MessageBoxA(g_hMainWindow, ("Error generating HTML report: " + string(e.what())).c_str(),
            "Error", MB_ICONERROR);
        return "";
    }
}

// Helper function to append text to output box
void AppendText(const string& text) {
    SendMessageA(g_hOutputTextBox, EM_REPLACESEL, 0, (LPARAM)(text.c_str()));
    SendMessageA(g_hOutputTextBox, EM_REPLACESEL, 0, (LPARAM)"\r\n");
}

// Analysis function running in separate thread
void PerformAnalysis() {
    fs::path app_dir = get_app_directory();
    fs::path upload_folder = app_dir / "Upload_Files";
    fs::path analysis_folder = app_dir / "Analysis_Data";

    try {
        createDirectory(upload_folder.string());
        createDirectory(analysis_folder.string());
    }
    catch (const exception& e) {
        AppendText("Error creating folders: " + string(e.what()));
        EnableWindow(g_hAnalyzeButton, TRUE);
        g_isAnalyzing = false;
        return;
    }

    string uploaded_file_path = g_selectedFilePath;
    fs::path UploadedFilePath = uploaded_file_path;

    if (!fs::exists(UploadedFilePath)) {
        AppendText("Error: File not found!");
        EnableWindow(g_hAnalyzeButton, TRUE);
        MessageBoxA(g_hMainWindow, "File not found!", "Error", MB_ICONERROR);
        g_isAnalyzing = false;
        SetWindowTextA(g_hStatusLabel, "Status: File not found");
        SendMessage(g_hProgressBar, PBM_SETPOS, 0, 0);
        return;
    }

    if (!fs::is_regular_file(UploadedFilePath)) {
        AppendText("Error: Not a valid file!");
        EnableWindow(g_hAnalyzeButton, TRUE);
        MessageBoxA(g_hMainWindow, "Not a valid file!", "Error", MB_ICONERROR);
        g_isAnalyzing = false;
        SetWindowTextA(g_hStatusLabel, "Status: Invalid file");
        SendMessage(g_hProgressBar, PBM_SETPOS, 0, 0);
        return;
    }

    SendMessage(g_hProgressBar, PBM_SETPOS, 10, 0);
    SetWindowTextA(g_hStatusLabel, "Status: Calculating hashes...");
    UpdateThreatLevel("Analyzing...", COLOR_WARNING);

    AppendText("---------------------------------------");
    AppendText("SIGNATURE BASED ANALYSIS");
    AppendText("---------------------------------------");

    string File_Hash = calculate_sha256(UploadedFilePath);

    if (File_Hash == "Hash_Error") {
        AppendText("Error calculating hash!");
        EnableWindow(g_hAnalyzeButton, TRUE);
        g_isAnalyzing = false;
        SetWindowTextA(g_hStatusLabel, "Status: Hash calculation failed");
        return;
    }

    fs::path hash_file_path = analysis_folder / (UploadedFilePath.filename().string() + "_hash.txt");
    try {
        ofstream hash_file(hash_file_path);
        if (hash_file.is_open()) {
            hash_file << File_Hash << endl;
            hash_file.close();
        }
    }
    catch (const exception& e) {
        AppendText("Warning: Could not save hash file");
    }

    AppendText("File: " + UploadedFilePath.filename().string());
    AppendText("SHA-256: " + File_Hash);

    SendMessage(g_hProgressBar, PBM_SETPOS, 30, 0);

    fs::path known_hashes_path = analysis_folder / "known_hashes.txt";
    bool isMalicious = compare_hash(File_Hash, known_hashes_path);

    if (isMalicious) {
        AppendText("ALERT: MALICIOUS FILE DETECTED!");
        UpdateThreatLevel("MALICIOUS", COLOR_DANGER);
    }
    else {
        AppendText("Hash not in malicious database");
    }
    AppendText("");

    SetWindowTextA(g_hStatusLabel, "Status: Generating fuzzy hash...");
    SendMessage(g_hProgressBar, PBM_SETPOS, 45, 0);

    AppendText("---------------------------------------");
    AppendText("FUZZY HASH ANALYSIS");
    AppendText("---------------------------------------");

    string fuzzy_hash = generate_fuzzy_hash(UploadedFilePath);

    if (fuzzy_hash == "Fuzzy_Error") {
        AppendText("Error generating fuzzy hash");
        fuzzy_hash = "N/A";
    }
    else {
        AppendText("Fuzzy Hash: " + fuzzy_hash);

        try {
            fs::path fuzzy_hash_file_path = analysis_folder / (UploadedFilePath.filename().string() + "_fuzzy.txt");
            ofstream fuzzy_file(fuzzy_hash_file_path);
            if (fuzzy_file.is_open()) {
                fuzzy_file << fuzzy_hash << endl;
                fuzzy_file.close();
            }
        }
        catch (const exception& e) {
            AppendText("Warning: Could not save fuzzy hash file");
        }
    }

    fs::path known_fuzzy_path = analysis_folder / "known_fuzzy_hashes.txt";
    FuzzyHashResult fuzzy_result = check_fuzzy_hash(fuzzy_hash, known_fuzzy_path);
    AppendText("Similarity: " + to_string(fuzzy_result.similarity_score) + "%");

    if (fuzzy_result.is_suspicious) {
        AppendText("STATUS: SUSPICIOUS (Match: " + fuzzy_result.matched_pattern + ")");
        if (!isMalicious) {
            UpdateThreatLevel("SUSPICIOUS", COLOR_WARNING);
        }
    }
    else {
        AppendText("STATUS: NOT SUSPICIOUS");
    }
    AppendText("");

    SetWindowTextA(g_hStatusLabel, "Status: Analyzing Base64 content...");
    SendMessage(g_hProgressBar, PBM_SETPOS, 60, 0);

    AppendText("---------------------------------------");
    AppendText("BASE64 ANALYSIS");
    AppendText("---------------------------------------");

    vector<Base64String> results;
    try {
        string content = readFileSafe(uploaded_file_path);
        if (content.empty()) {
            AppendText("Warning: File is empty or too large to analyze");
        }
        else {
            results = extractBase64(content);
            AppendText("Found " + to_string(results.size()) + " Base64 strings");

            if (results.size() == 0) {
                AppendText("No Base64 strings detected.");
            }
            else {
                int dangerousCount = 0;
                for (size_t i = 0; i < results.size(); i++) {
                    AppendText("---------------------------------------");
                    AppendText("Item [" + to_string(i + 1) + "]");
                    string encodedShort = results[i].encoded.length() > 100 ?
                        results[i].encoded.substr(0, 100) + "..." : results[i].encoded;
                    AppendText("Encoded: " + encodedShort);
                    AppendText("Length: " + to_string(results[i].encoded.length()) + " chars");

                    if (results[i].isExecutable) {
                        AppendText("*** ALERT: MZ header detected (Windows Executable) ***");
                        dangerousCount++;
                    }
                    if (results[i].isPDF) {
                        AppendText("*** PDF file detected ***");
                    }
                }

                if (dangerousCount > 0 && !isMalicious) {
                    UpdateThreatLevel("HIGH RISK", COLOR_DANGER);
                }
            }
        }
    }
    catch (const exception& e) {
        AppendText("Base64 analysis error: " + string(e.what()));
    }
    AppendText("");

    SetWindowTextA(g_hStatusLabel, "Status: Extracting metadata...");
    SendMessage(g_hProgressBar, PBM_SETPOS, 75, 0);

    AppendText("---------------------------------------");
    AppendText("FILE METADATA");
    AppendText("---------------------------------------");

    fileMetaData data;
    string detectedType;
    bool extensionMatch = false;

    try {
        fs::path p(uploaded_file_path);

        data = getMetaData(uploaded_file_path);
        AppendText("Name: " + data.name);
        AppendText("Path: " + data.path);
        AppendText("Size: " + to_string(data.size) + " bytes (" + formatFileSize(data.size) + ")");
        AppendText("Type: " + string(data.Regular ? "Regular File" : data.directory ? "Directory" : "Other"));
        AppendText("Last modified: " + data.last_modified);
        AppendText("Readable: " + string(data.read ? "Yes" : "No"));
        AppendText("Writeable: " + string(data.write ? "Yes" : "No"));

        AppendText("");
        AppendText("------ File Type Validation ------");
        detectedType = validateFileType(uploaded_file_path);
        AppendText("Detected Type: " + detectedType);
        AppendText("Extension: " + (p.extension().string().empty() ? "None" : p.extension().string()));

        string ext = p.extension().string();
        transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

        // Check extension match
        if ((ext == ".png" && detectedType == "PNG Image") ||
            ((ext == ".jpg" || ext == ".jpeg") && detectedType == "JPEG Image") ||
            (ext == ".pdf" && detectedType == "PDF Document") ||
            (ext == ".txt" && detectedType == "Text File") ||
            ((ext == ".exe" || ext == ".dll") && detectedType == "Windows Executable (PE)") ||
            (ext == ".zip" && detectedType.find("ZIP") != string::npos)) {
            extensionMatch = true;
        }

        if (extensionMatch) {
            AppendText("Validation: MATCH");
        }
        else {
            AppendText("Validation: WARNING - Extension/Type Mismatch!");
            if (!isMalicious && !fuzzy_result.is_suspicious) {
                UpdateThreatLevel("SUSPICIOUS", COLOR_WARNING);
            }
        }

        AppendText("");
        AppendText("Taking file snapshot...");
        takeSnapshot(p);
        AppendText("Checking for changes...");
        detectChanges();

        AppendText("");
        AppendText("---------------------------------------");
        AppendText("Analysis Complete");
        AppendText("---------------------------------------");
    }
    catch (const exception& e) {
        AppendText("Error: " + string(e.what()));
        EnableWindow(g_hAnalyzeButton, TRUE);
        SetWindowTextA(g_hStatusLabel, "Status: Error occurred");
        SendMessage(g_hProgressBar, PBM_SETPOS, 0, 0);
        g_isAnalyzing = false;
        return;
    }

    SetWindowTextA(g_hStatusLabel, "Status: Generating HTML report...");
    SendMessage(g_hProgressBar, PBM_SETPOS, 90, 0);

    AppendText("");
    AppendText("Generating comprehensive HTML report...");

    g_lastReportPath = generateHTMLReport(uploaded_file_path, File_Hash, fuzzy_result, results,
        data, detectedType, extensionMatch, isMalicious);

    if (!g_lastReportPath.empty()) {
        AppendText("Report saved: " + g_lastReportPath);
        EnableWindow(g_hOpenReportButton, TRUE);

        // Open report in browser
        string cmd = "cmd /c start \"\" \"" + g_lastReportPath + "\"";
        system(cmd.c_str());
    }

    SendMessage(g_hProgressBar, PBM_SETPOS, 100, 0);
    SetWindowTextA(g_hStatusLabel, "Status: Analysis complete!");
    AppendText("");
    AppendText("Analysis complete! Report opened in browser.");

    // Update final threat level
    if (isMalicious) {
        UpdateThreatLevel("MALICIOUS", COLOR_DANGER);
    }
    else if (fuzzy_result.is_suspicious || !extensionMatch) {
        UpdateThreatLevel("SUSPICIOUS", COLOR_WARNING);
    }
    else {
        UpdateThreatLevel("SAFE", COLOR_SUCCESS);
    }

    EnableWindow(g_hAnalyzeButton, TRUE);
    g_isAnalyzing = false;

    // Add to history
    string historyItem = fs::path(uploaded_file_path).filename().string() + " - " +
        (isMalicious ? "MALICIOUS" : fuzzy_result.is_suspicious ? "SUSPICIOUS" : "SAFE");
    SendMessageA(g_hHistoryList, LB_ADDSTRING, 0, (LPARAM)historyItem.c_str());

    string statusMsg = "Analysis completed successfully!\n\n";
    statusMsg += "SHA-256 hash calculated\n";
    statusMsg += "Fuzzy hash analyzed\n";
    statusMsg += "Base64 content scanned (" + to_string(results.size()) + " found)\n";
    statusMsg += "Metadata extracted\n";
    statusMsg += "HTML report generated\n\n";
    statusMsg += "Threat Level: " + string(isMalicious ? "MALICIOUS" :
        fuzzy_result.is_suspicious ? "SUSPICIOUS" : "SAFE");

    MessageBoxA(g_hMainWindow, statusMsg.c_str(), "Analysis Complete",
        isMalicious ? MB_ICONERROR : MB_ICONINFORMATION);
}

// Browse button handler
void BrowseForFile() {
    OPENFILENAMEA ofn;
    char szFile[260] = { 0 };

    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWindow;
    ofn.lpstrFile = szFile;
    ofn.nMaxFile = sizeof(szFile);
    ofn.lpstrFilter = "All Files (*.*)\0*.*\0Executables (*.exe)\0*.exe\0Documents (*.pdf;*.doc;*.docx)\0*.pdf;*.doc;*.docx\0Images (*.jpg;*.png;*.gif)\0*.jpg;*.png;*.gif\0";
    ofn.nFilterIndex = 1;
    ofn.lpstrFileTitle = NULL;
    ofn.nMaxFileTitle = 0;
    ofn.lpstrInitialDir = NULL;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_EXPLORER | OFN_NOCHANGEDIR;

    if (GetOpenFileNameA(&ofn) == TRUE) {
        g_selectedFilePath = ofn.lpstrFile;
        SetWindowTextA(g_hFilePathEdit, g_selectedFilePath.c_str());
        UpdateFileInfo(g_selectedFilePath);
        UpdateThreatLevel("Unknown", COLOR_TEXT_MUTED);
        AppendText("File selected: " + g_selectedFilePath);
        EnableWindow(g_hAnalyzeButton, TRUE);
    }
}

void StartAnalysis() {
    if (g_selectedFilePath.empty()) {
        MessageBoxA(g_hMainWindow, "Please select a file first!", "No File Selected", MB_ICONWARNING);
        return;
    }

    if (g_isAnalyzing) {
        MessageBoxA(g_hMainWindow, "Analysis already in progress!", "Busy", MB_ICONWARNING);
        return;
    }

    // Clear previous output
    SetWindowTextA(g_hOutputTextBox, "");
    SendMessage(g_hProgressBar, PBM_SETPOS, 0, 0);

    g_isAnalyzing = true;
    EnableWindow(g_hAnalyzeButton, FALSE);
    SetWindowTextA(g_hStatusLabel, "Status: Starting analysis...");

    AppendText("Starting File Analysis...");
    AppendText("File: " + g_selectedFilePath);
    AppendText("");

    // Run analysis in separate thread to keep UI responsive
    thread analysisThread(PerformAnalysis);
    analysisThread.detach();
}

void ClearAll() {
    SetWindowTextA(g_hFilePathEdit, "");
    SetWindowTextA(g_hOutputTextBox, "");
    SetWindowTextA(g_hFileNameLabel, "File Name: -");
    SetWindowTextA(g_hFileSizeLabel, "File Size: -");
    SetWindowTextA(g_hFileTypeLabel, "File Type: -");
    UpdateThreatLevel("Unknown", COLOR_TEXT_MUTED);
    SetWindowTextA(g_hStatusLabel, "Status: Ready - Select a file to begin analysis");
    SendMessage(g_hProgressBar, PBM_SETPOS, 0, 0);

    g_selectedFilePath = "";
    EnableWindow(g_hAnalyzeButton, FALSE);

    AppendText("Interface cleared. Ready for new analysis.");
}

void OpenReport() {
    if (g_lastReportPath.empty() || !fileExists(g_lastReportPath)) {
        MessageBoxA(g_hMainWindow, "No report available to open!", "No Report", MB_ICONINFORMATION);
        return;
    }

    string cmd = "cmd /c start \"\" \"" + g_lastReportPath + "\"";
    system(cmd.c_str());
}

void OpenAnalysisFolder() {
    fs::path analysis_folder = get_app_directory() / "Analysis_Data";
    if (!fileExists(analysis_folder.string())) {
        createDirectory(analysis_folder.string());
    }

    ShellExecuteA(NULL, "open", analysis_folder.string().c_str(), NULL, NULL, SW_SHOWDEFAULT);
}

void ShowAbout() {
    string aboutMsg = "Advanced File Sandbox Analyzer\n";
    aboutMsg += "Professional Edition v2.0\n\n";
    aboutMsg += "Features:\n";
    aboutMsg += "  - SHA-256 Hash Analysis\n";
    aboutMsg += "  - Fuzzy Hashing (ssdeep-like)\n";
    aboutMsg += "  - Base64 Content Detection\n";
    aboutMsg += "  - File Metadata Extraction\n";
    aboutMsg += "  - Type Validation\n";
    aboutMsg += "  - File Monitoring\n";
    aboutMsg += "  - Quarantine System\n";
    aboutMsg += "  - HTML Report Generation\n\n";
    aboutMsg += "(C) 2026 Security Research Project\n";
    aboutMsg += "For Educational & Research Purposes Only\n\n";
    aboutMsg += "Developer: Cybersecurity Team\n";
    aboutMsg += "Version: 2.0.0";

    MessageBoxA(g_hMainWindow, aboutMsg.c_str(), "About", MB_ICONINFORMATION);
}

void QuarantineFile() {
    if (g_selectedFilePath.empty()) {
        MessageBoxA(g_hMainWindow, "Please select a file first!", "No File Selected", MB_ICONWARNING);
        return;
    }

    int result = MessageBoxA(g_hMainWindow,
        "Are you sure you want to quarantine this file?\n\nThe file will be copied to the Quarantine folder.",
        "Confirm Quarantine", MB_YESNO | MB_ICONQUESTION);

    if (result == IDYES) {
        if (quarantineFile(g_selectedFilePath, "Manual quarantine by user")) {
            AppendText("File quarantined successfully");
            MessageBoxA(g_hMainWindow, "File has been quarantined successfully!", "Success", MB_ICONINFORMATION);
        }
        else {
            AppendText("Failed to quarantine file");
            MessageBoxA(g_hMainWindow, "Failed to quarantine file!", "Error", MB_ICONERROR);
        }
    }
}

void StartMonitoring() {
    if (g_selectedFilePath.empty()) {
        MessageBoxA(g_hMainWindow, "Please select a file first!", "No File Selected", MB_ICONWARNING);
        return;
    }

    if (g_monitoringActive) {
        MessageBoxA(g_hMainWindow, "Monitoring is already active!", "Already Monitoring", MB_ICONWARNING);
        return;
    }

    AppendText("Starting file monitoring for 30 seconds...");
    SetWindowTextA(g_hStatusLabel, "Status: Monitoring file...");

    thread monitorThread([&]() {
        monitorFileRealtime(g_selectedFilePath, 30);
        SetWindowTextA(g_hStatusLabel, "Status: Monitoring complete");
        AppendText("Monitoring session ended");
        });
    monitorThread.detach();
}

// Helper function to draw the banner gradient
void DrawGradient(HDC hdc, RECT rect, COLORREF color1, COLORREF color2) {
    TRIVERTEX vertex[2];
    vertex[0].x = rect.left;
    vertex[0].y = rect.top;
    vertex[0].Red = GetRValue(color1) << 8;
    vertex[0].Green = GetGValue(color1) << 8;
    vertex[0].Blue = GetBValue(color1) << 8;
    vertex[0].Alpha = 0x0000;

    vertex[1].x = rect.right;
    vertex[1].y = rect.bottom;
    vertex[1].Red = GetRValue(color2) << 8;
    vertex[1].Green = GetGValue(color2) << 8;
    vertex[1].Blue = GetBValue(color2) << 8;
    vertex[1].Alpha = 0x0000;

    GRADIENT_RECT gRect;
    gRect.UpperLeft = 0;
    gRect.LowerRight = 1;

    GradientFill(hdc, vertex, 2, &gRect, 1, GRADIENT_FILL_RECT_H);
}

// Window procedure
LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
    case WM_CREATE: {
        // Initialize common controls
        INITCOMMONCONTROLSEX icex;
        icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
        icex.dwICC = ICC_PROGRESS_CLASS;
        InitCommonControlsEx(&icex);

        // Create fonts
        g_hFont = CreateFont(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, TEXT("Segoe UI"));

        g_hBoldFont = CreateFont(16, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, TEXT("Segoe UI"));

        g_hTitleFont = CreateFont(28, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, TEXT("Segoe UI"));

        g_hSmallFont = CreateFont(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, TEXT("Segoe UI"));

        // Create brushes
        g_hBgBrush = CreateSolidBrush(COLOR_BG);
        g_hPanelBrush = CreateSolidBrush(COLOR_PANEL);
        g_hDarkBrush = CreateSolidBrush(RGB(10, 15, 30)); // Deep dark blue-black for output text box

        // Create title (part of the gradient banner, transparent background)
        g_hTitleLabel = CreateWindowA("STATIC", "Advanced File Sandbox Analyzer",
            WS_CHILD | WS_VISIBLE | SS_CENTER,
            20, 15, 1250, 40, hwnd, NULL, NULL, NULL);
        SendMessage(g_hTitleLabel, WM_SETFONT, (WPARAM)g_hTitleFont, TRUE);

        // Subtitle (transparent background)
        g_hSubtitleLabel = CreateWindowA("STATIC", "Professional Security Analysis Tool",
            WS_CHILD | WS_VISIBLE | SS_CENTER,
            20, 52, 1250, 20, hwnd, NULL, NULL, NULL);
        SendMessage(g_hSubtitleLabel, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        // File selection section label
        HWND hSelectFileLabel = CreateWindowA("STATIC", "Select File:",
            WS_CHILD | WS_VISIBLE,
            20, 96, 110, 25, hwnd, NULL, NULL, NULL);
        SendMessage(hSelectFileLabel, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        // Filepath edit (Slate 800 background, white text)
        g_hFilePathEdit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_READONLY,
            140, 93, 810, 28, hwnd, (HMENU)(INT_PTR)ID_FILEPATH_EDIT, NULL, NULL);
        SendMessage(g_hFilePathEdit, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        // Browse button
        g_hBrowseButton = CreateWindowA("BUTTON", "Browse",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            960, 93, 100, 28, hwnd, (HMENU)(INT_PTR)ID_BROWSE_BUTTON, NULL, NULL);
        SendMessage(g_hBrowseButton, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        // Analyze button
        g_hAnalyzeButton = CreateWindowA("BUTTON", "START ANALYSIS",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
            1070, 93, 200, 28, hwnd, (HMENU)(INT_PTR)ID_ANALYZE_BUTTON, NULL, NULL);
        SendMessage(g_hAnalyzeButton, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        // File information group
        g_hFileInfoGroup = CreateWindowA("BUTTON", "File Information",
            WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
            20, 145, 400, 150, hwnd, (HMENU)(INT_PTR)ID_FILE_INFO_GROUP, NULL, NULL);
        SendMessage(g_hFileInfoGroup, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        g_hFileNameLabel = CreateWindowA("STATIC", "File Name: -",
            WS_CHILD | WS_VISIBLE,
            35, 175, 370, 20, hwnd, (HMENU)(INT_PTR)ID_FILE_NAME_LABEL, NULL, NULL);
        SendMessage(g_hFileNameLabel, WM_SETFONT, (WPARAM)g_hSmallFont, TRUE);

        g_hFileSizeLabel = CreateWindowA("STATIC", "File Size: -",
            WS_CHILD | WS_VISIBLE,
            35, 200, 370, 20, hwnd, (HMENU)(INT_PTR)ID_FILE_SIZE_LABEL, NULL, NULL);
        SendMessage(g_hFileSizeLabel, WM_SETFONT, (WPARAM)g_hSmallFont, TRUE);

        g_hFileTypeLabel = CreateWindowA("STATIC", "File Type: -",
            WS_CHILD | WS_VISIBLE,
            35, 225, 370, 20, hwnd, (HMENU)(INT_PTR)ID_FILE_TYPE_LABEL, NULL, NULL);
        SendMessage(g_hFileTypeLabel, WM_SETFONT, (WPARAM)g_hSmallFont, TRUE);

        g_hThreatLevelLabel = CreateWindowA("STATIC", "Threat Level: Unknown",
            WS_CHILD | WS_VISIBLE,
            35, 255, 370, 25, hwnd, (HMENU)(INT_PTR)ID_THREAT_LEVEL_LABEL, NULL, NULL);
        SendMessage(g_hThreatLevelLabel, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        // Quick actions group
        HWND hActionsGroup = CreateWindowA("BUTTON", "Quick Actions",
            WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
            430, 145, 440, 150, hwnd, NULL, NULL, NULL);
        SendMessage(hActionsGroup, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        // Grid buttons for Actions
        g_hOpenReportButton = CreateWindowA("BUTTON", "Open Report",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
            445, 175, 195, 32, hwnd, (HMENU)(INT_PTR)ID_OPEN_REPORT_BUTTON, NULL, NULL);
        SendMessage(g_hOpenReportButton, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hQuarantineButton = CreateWindowA("BUTTON", "Quarantine File",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            655, 175, 195, 32, hwnd, (HMENU)(INT_PTR)ID_QUARANTINE_BUTTON, NULL, NULL);
        SendMessage(g_hQuarantineButton, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hMonitorButton = CreateWindowA("BUTTON", "Monitor File",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            445, 212, 195, 32, hwnd, (HMENU)(INT_PTR)ID_MONITOR_BUTTON, NULL, NULL);
        SendMessage(g_hMonitorButton, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hOpenFolderButton = CreateWindowA("BUTTON", "Open Folder",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            655, 212, 195, 32, hwnd, (HMENU)(INT_PTR)ID_OPEN_FOLDER_BUTTON, NULL, NULL);
        SendMessage(g_hOpenFolderButton, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hClearButton = CreateWindowA("BUTTON", "Clear UI",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            445, 249, 195, 32, hwnd, (HMENU)(INT_PTR)ID_CLEAR_BUTTON, NULL, NULL);
        SendMessage(g_hClearButton, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hAboutButton = CreateWindowA("BUTTON", "About App",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            655, 249, 195, 32, hwnd, (HMENU)(INT_PTR)ID_ABOUT_BUTTON, NULL, NULL);
        SendMessage(g_hAboutButton, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        // Analysis history group
        HWND hHistoryGroup = CreateWindowA("BUTTON", "Analysis History",
            WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
            880, 145, 390, 150, hwnd, NULL, NULL, NULL);
        SendMessage(hHistoryGroup, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        g_hHistoryList = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", "",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY,
            895, 175, 360, 110, hwnd, (HMENU)(INT_PTR)ID_HISTORY_LIST, NULL, NULL);
        SendMessage(g_hHistoryList, WM_SETFONT, (WPARAM)g_hSmallFont, TRUE);

        // Elegant separator line
        CreateWindowA("STATIC", "",
            WS_CHILD | WS_VISIBLE | SS_ETCHEDHORZ,
            20, 310, 1250, 1, hwnd, NULL, NULL, NULL);

        // Status label
        g_hStatusLabel = CreateWindowA("STATIC", "Status: Ready - Select a file to begin analysis",
            WS_CHILD | WS_VISIBLE,
            20, 320, 1250, 20, hwnd, (HMENU)(INT_PTR)ID_STATUS_LABEL, NULL, NULL);
        SendMessage(g_hStatusLabel, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        // Progress bar
        g_hProgressBar = CreateWindowExA(0, "msctls_progress32", NULL,
            WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
            20, 345, 1250, 24, hwnd, (HMENU)(INT_PTR)ID_PROGRESS_BAR, NULL, NULL);
        SendMessage(g_hProgressBar, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

        // Output section label
        g_hOutputLabel = CreateWindowA("STATIC", "Analysis Output",
            WS_CHILD | WS_VISIBLE,
            20, 385, 200, 25, hwnd, NULL, NULL, NULL);
        SendMessage(g_hOutputLabel, WM_SETFONT, (WPARAM)g_hBoldFont, TRUE);

        // Output textbox (Deep dark blue-black background, green terminal text)
        g_hOutputTextBox = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
            ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY,
            20, 410, 1250, 390, hwnd, (HMENU)(INT_PTR)ID_OUTPUT_TEXTBOX, NULL, NULL);
        HFONT hConsoleFont = CreateFont(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, TEXT("Consolas"));
        SendMessage(g_hOutputTextBox, WM_SETFONT, (WPARAM)hConsoleFont, TRUE);

        // Footer (muted color)
        g_hFooterLabel = CreateWindowA("STATIC", "Advanced File Sandbox Analyzer v2.0 (C) 2026 | For Security Analysis & Research Only",
            WS_CHILD | WS_VISIBLE | SS_CENTER,
            20, 815, 1250, 20, hwnd, NULL, NULL, NULL);
        SendMessage(g_hFooterLabel, WM_SETFONT, (WPARAM)g_hSmallFont, TRUE);

        // Initial welcome message in console
        AppendText("+---------------------------------------------------------------+");
        AppendText("|        Welcome to Advanced File Sandbox Analyzer v2.0        |");
        AppendText("|                  Professional Security Tool                  |");
        AppendText("+---------------------------------------------------------------+");
        AppendText("");
        AppendText("[INFO] Features:");
        AppendText("  * SHA-256 & Fuzzy Hash Analysis");
        AppendText("  * Base64 Content Detection");
        AppendText("  * File Type Validation");
        AppendText("  * Real-time Monitoring");
        AppendText("  * Quarantine System");
        AppendText("  * Comprehensive HTML Reports");
        AppendText("");
        AppendText("[GUIDE] Instructions:");
        AppendText("  1. Click 'Browse' to select a file");
        AppendText("  2. Click 'START ANALYSIS' to begin");
        AppendText("  3. Review the analysis results");
        AppendText("  4. Check the HTML report for details");
        AppendText("");
        AppendText("[WARNING] Note: This tool is for educational and research purposes only.");
        AppendText("");

        return 0;
    }

    case WM_COMMAND: {
        switch (LOWORD(wParam)) {
        case ID_BROWSE_BUTTON:
            BrowseForFile();
            break;
        case ID_ANALYZE_BUTTON:
            StartAnalysis();
            break;
        case ID_CLEAR_BUTTON:
            ClearAll();
            break;
        case ID_OPEN_REPORT_BUTTON:
            OpenReport();
            break;
        case ID_OPEN_FOLDER_BUTTON:
            OpenAnalysisFolder();
            break;
        case ID_ABOUT_BUTTON:
            ShowAbout();
            break;
        case ID_QUARANTINE_BUTTON:
            QuarantineFile();
            break;
        case ID_MONITOR_BUTTON:
            StartMonitoring();
            break;
        }
        return 0;
    }

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        
        // Draw the top gradient banner
        RECT rectBanner = { 0, 0, 1310, 80 };
        DrawGradient(hdc, rectBanner, RGB(99, 102, 241), RGB(168, 85, 247)); // Indigo to Purple
        
        // Draw a clean bottom border for the banner
        RECT rectBorder = { 0, 79, 1310, 80 };
        HBRUSH hBorderBrush = CreateSolidBrush(RGB(55, 65, 81)); // Gray 700
        FillRect(hdc, &rectBorder, hBorderBrush);
        DeleteObject(hBorderBrush);

        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        HDC hdcStatic = (HDC)wParam;
        HWND hwndControl = (HWND)lParam;

        // Custom draw for Title and Subtitle labels on the gradient banner
        if (hwndControl == g_hTitleLabel || hwndControl == g_hSubtitleLabel) {
            SetBkMode(hdcStatic, TRANSPARENT);
            SetTextColor(hdcStatic, RGB(255, 255, 255)); // Crisp White
            return (LRESULT)GetStockObject(HOLLOW_BRUSH);
        }

        // Custom draw for Output terminal box (which is ES_READONLY edit box and triggers WM_CTLCOLORSTATIC)
        if (hwndControl == g_hOutputTextBox) {
            SetBkColor(hdcStatic, RGB(10, 15, 30)); // Deep dark blue-black
            SetTextColor(hdcStatic, RGB(34, 197, 94)); // Bright Green
            return (LRESULT)g_hDarkBrush;
        }

        // Custom draw for Filepath text box (which is ES_READONLY edit box and triggers WM_CTLCOLORSTATIC)
        if (hwndControl == g_hFilePathEdit) {
            SetBkColor(hdcStatic, COLOR_PANEL);
            SetTextColor(hdcStatic, COLOR_TEXT_LIGHT);
            return (LRESULT)g_hPanelBrush;
        }

        // Custom draw for Group Boxes (BUTTON class controls)
        char className[256];
        GetClassNameA(hwndControl, className, sizeof(className));
        if (strcmp(className, "BUTTON") == 0) {
            SetBkMode(hdcStatic, TRANSPARENT);
            SetTextColor(hdcStatic, COLOR_ACCENT); // Indigo Accent for group headers
            return (LRESULT)g_hBgBrush;
        }

        // Standard labels
        SetBkMode(hdcStatic, TRANSPARENT);
        
        if (hwndControl == g_hThreatLevelLabel) {
            SetTextColor(hdcStatic, g_threatLevelColor);
        } else if (hwndControl == g_hStatusLabel) {
            SetTextColor(hdcStatic, RGB(129, 140, 248)); // Indigo 400
        } else if (hwndControl == g_hFooterLabel) {
            SetTextColor(hdcStatic, COLOR_TEXT_MUTED); // Muted footer
        } else {
            SetTextColor(hdcStatic, COLOR_TEXT_LIGHT); // Standard Slate 100 text
        }

        return (LRESULT)g_hBgBrush;
    }

    case WM_CTLCOLOREDIT: {
        HDC hdcEdit = (HDC)wParam;
        SetBkColor(hdcEdit, COLOR_PANEL);
        SetTextColor(hdcEdit, COLOR_TEXT_LIGHT);
        return (LRESULT)g_hPanelBrush;
    }

    case WM_CTLCOLORLISTBOX: {
        HDC hdcListBox = (HDC)wParam;
        SetBkColor(hdcListBox, COLOR_PANEL);
        SetTextColor(hdcListBox, COLOR_TEXT_LIGHT);
        return (LRESULT)g_hPanelBrush;
    }

    case WM_DESTROY:
        if (g_hFont) DeleteObject(g_hFont);
        if (g_hBoldFont) DeleteObject(g_hBoldFont);
        if (g_hTitleFont) DeleteObject(g_hTitleFont);
        if (g_hSmallFont) DeleteObject(g_hSmallFont);
        if (g_hBgBrush) DeleteObject(g_hBgBrush);
        if (g_hPanelBrush) DeleteObject(g_hPanelBrush);
        if (g_hDarkBrush) DeleteObject(g_hDarkBrush);
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProc(hwnd, uMsg, wParam, lParam);
}

// Main entry point
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    const char CLASS_NAME[] = "SandboxAnalyzerProfessionalClass";

    WNDCLASSA wc = { };
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = CLASS_NAME;
    wc.hbrBackground = CreateSolidBrush(COLOR_BG);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIcon(NULL, IDI_SHIELD);

    if (!RegisterClassA(&wc)) {
        MessageBoxA(NULL, "Window Registration Failed!", "Error", MB_ICONERROR);
        return 0;
    }

    g_hMainWindow = CreateWindowExA(
        0,
        CLASS_NAME,
        "Advanced File Sandbox Analyzer - Professional Edition v2.0",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 1310, 900,
        NULL,
        NULL,
        hInstance,
        NULL
    );

    if (g_hMainWindow == NULL) {
        MessageBoxA(NULL, "Window Creation Failed!", "Error", MB_ICONERROR);
        return 0;
    }

    ShowWindow(g_hMainWindow, nCmdShow);
    UpdateWindow(g_hMainWindow);

    MSG msg = { };
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}