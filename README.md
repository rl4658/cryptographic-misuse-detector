# CryptoScan — Cryptographic Misuse Detector

A high-performance static analysis platform that detects cryptographic implementation errors and hardcoded secrets in source code using a dual-engine approach:
1. **Rule-Based Engine:** Semgrep with custom, highly broadened YAML rules.
2. **LLM Engine:** Local semantic analysis powered by `deepseek-coder-1.3b-instruct` (GPU-accelerated) with optional fallback to Google Gemini.

The system is designed to scan any arbitrary GitHub repository and compute real-world comparative metrics (Overlap & Unique Findings) to evaluate the strengths of both analysis methodologies.

---

## Features

- 🌐 **Real-time Web Dashboard:** A sleek, dark-mode UI built with FastAPI and Server-Sent Events (SSE) for live scan streaming.
- 🚀 **GPU-Accelerated Local LLM:** Automatically downloads and runs the DeepSeek 1.3B model locally on your NVIDIA GPU (FP16 precision) if no API key is provided.
- 🔍 **Broad Vulnerability Coverage:** Custom rules catch hardcoded secrets (across env vars, dicts, kwargs), weak hashes (MD5, SHA1), broken ciphers (DES, ECB mode), insecure randomness, and SQL injection.
- 📊 **Relative Metrics Engine:** Bypasses the need for hardcoded "ground truth" files by comparing the LLM and Semgrep directly against each other, calculating tool agreement and generating a dynamic evaluation conclusion.

---

## Installation & Setup

```bash
# 1. Clone the repository
git clone <repo-url>
cd cryptographic-misuse-detector

# 2. Install dependencies (Requires Python 3.9+)
pip install -r requirements.txt

# 3. Environment Configuration
cp .env.example .env
```

### Model Selection
*   **Local GPU Mode (Default):** Leave `GOOGLE_API_KEY` commented out in the `.env` file. The app will automatically download the DeepSeek model on the first run and use your local GPU.
*   **Cloud API Mode:** Paste your Gemini API key into the `.env` file to use Google's cloud model instead.

---

## Usage

### 1. Web Interface (Recommended)
Start the backend server:
```bash
python -m uvicorn web.app:app --host 127.0.0.1 --port 8000 --reload
```
Open `http://127.0.0.1:8000` in your browser. Paste any GitHub repository URL (e.g., `https://github.com/jt-1010/cmpe138project`) and click **Scan Repo**. The findings and metrics will stream in live.

### 2. Command Line Interface
If you prefer running scans locally via the terminal:

```bash
# Scan a local directory using both tools
python -m scanner.main --target ./samples --mode both

# Scan using only the LLM
python -m scanner.main --target ./samples --mode llm

# Save the full report to a JSON file
python -m scanner.main --target ./samples --mode both --output report.json
```

---

## Developer Guide
For future contributors or if you wish to understand the inner workings of the dual-scanner architecture, the SSE pipeline, and the relative metrics methodology, please read the [DEVELOPER_GUIDE.md](./DEVELOPER_GUIDE.md).
