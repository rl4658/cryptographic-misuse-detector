# Cryptographic Misuse Detector — Developer Guide

Welcome to the Cryptographic Misuse Detector project! If you are taking over or contributing to this project, this document explains how the entire system works under the hood.

## System Architecture

The project consists of a hybrid backend (FastAPI) and a custom frontend (Vanilla JS/CSS) designed to scan codebases for cryptographic security flaws.

### 1. Dual-Scanner Engine
The core of the application relies on two entirely different static analysis approaches running in parallel:

*   **Rule-Based Engine (Semgrep):** Located in `scanner/semgrep_scanner.py`. This runs the Semgrep CLI under the hood using custom rules defined in `rules/semgrep/`. We wrote broad, highly robust YAML regex patterns that catch hardcoded secrets, weak hashes, insecure randomness, and configuration flaws (like disabled TLS and SQL injection) across Python, Java, and Go.
*   **LLM Engine (DeepSeek / Gemini):** Located in `scanner/llm_scanner.py` and `scanner/local_llm.py`. This reads files in chunks and prompts an LLM to find semantic logic flaws that rigid regex might miss. 
    *   **Cloud Mode:** Uses the Google Gemini 2.5 Flash API (via `GOOGLE_API_KEY`).
    *   **Local GPU Mode:** If the API key is missing or commented out in the `.env` file, the system automatically falls back to downloading and running `deepseek-coder-1.3b-instruct` entirely locally using HuggingFace Transformers. The code automatically detects and utilizes NVIDIA GPUs (`cuda`) with FP16 precision for massive speedups.

### 2. Relative Metrics Comparator
Located in `scanner/comparator.py`. 
*   **Old Design:** Originally, the project compared scans against a hardcoded `ground_truth.json` file to calculate absolute Precision, Recall, and F1 scores. This was abandoned because it breaks when scanning random real-world GitHub repositories.
*   **Current Design:** The comparator now uses **Relative Evaluation**. It compares the LLM findings directly against the Semgrep findings. It calculates:
    *   Total findings per tool.
    *   **Tool Agreement (Overlap):** Cases where both tools flagged the exact same line and vulnerability type (indicating extremely high confidence).
    *   **Unique Findings:** Cases where one tool found an issue the other missed.
    *   It also generates a dynamic text conclusion based on these numbers.

### 3. The Web Application
*   **Backend (`web/app.py`):** A FastAPI server. It provides a `/api/scan` endpoint that takes a GitHub URL. It shallow-clones the repository into a temporary directory (`C:\Users\<user>\AppData\Local\Temp\...`), runs both scanners on the local files, and streams the results back to the frontend in real-time using **Server-Sent Events (SSE)**.
*   **Frontend (`web/static/`):** A sleek, dark-mode, hacker-themed web interface.
    *   `index.html`: The markup, featuring dynamic finding lists and a comprehensive metrics dashboard.
    *   `app.js`: Connects to the SSE endpoint, parses incoming finding frames, constructs the UI cards, and renders the comparative metrics summary at the end.
    *   `styles.css`: Contains all the styling, including micro-animations and responsive flexbox layouts.

## Workflow: What happens when you click "Scan"?
1.  The user inputs a GitHub URL in the UI.
2.  `app.js` fires a POST request to `/api/scan`.
3.  FastAPI clones the repo into a temp folder using `git clone --depth 1`.
4.  FastAPI spins up two background threads: one for Semgrep, one for the LLM.
5.  As findings are generated, FastAPI yields them as SSE `data:` frames back to the client.
6.  `app.js` receives the frames and instantly renders the finding cards on the screen.
7.  Once both scanners finish, FastAPI passes both lists to `comparator.py`.
8.  `comparator.py` calculates the overlap and unique findings.
9.  FastAPI yields the final `metrics` SSE frame.
10. `app.js` renders the final comparative summary dashboard and the temp folder is deleted.

## Adding New Rules
If you need to catch a new type of vulnerability:
1.  **Semgrep:** Open `rules/semgrep/python_crypto.yaml` (or java/go) and add a new pattern block. Ensure the `vuln_type` in the metadata maps to one of the known types in the system.
2.  **LLM:** The LLM uses a predefined prompt in `llm_scanner.py`. You generally don't need to update it unless you are adding a completely new category of vulnerability (e.g., Cross-Site Scripting), in which case you should add it to the prompt instructions.

## Known Limitations / Troubleshooting
*   **Dependency Conflicts:** You might see a pip warning about `click` versions clashing between `semgrep` and `transformers`. This is safe to ignore; the application functions normally.
*   **Local LLM VRAM Usage:** The DeepSeek 1.3B model requires roughly 3-4GB of VRAM. If it crashes, ensure no other heavy GPU applications are running.
*   **No Findings?** If you scan a repo and get 0 findings, verify that the repository actually contains Python, Java, or Go code. Semgrep rules are language-specific.
