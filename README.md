# AI-Based Email Phishing Detection and Labeling Chrome Extension

A fully working AI-powered Chrome extension that detects phishing emails in Gmail
in real time using a Python FastAPI backend with DistilBERT NLP + URL heuristics.

---

## Project Structure

```
D:\phishing-detector\
│
├── start_backend.bat          <- Double-click to start the server
│
├── backend\
│   ├── main.py                <- FastAPI app  (POST /analyze endpoint)
│   ├── model.py               <- DistilBERT classifier + heuristic fallback
│   ├── utils.py               <- URL scorer, text cleaner, decision engine
│   ├── requirements.txt       <- Python dependencies
│   ├── test_backend.py        <- Offline unit tests (no server needed)
│   └── test_api_live.py       <- Live API tests (server must be running)
│
└── extension\
    ├── manifest.json          <- Chrome Extension Manifest V3
    ├── content.js             <- Gmail DOM watcher + label injector
    ├── background.js          <- Service worker (stores results per tab)
    ├── popup.html             <- Toolbar popup UI
    ├── popup.js               <- Popup logic
    ├── styles.css             <- Gmail label banner styles
    └── icons\
        ├── icon16.png
        ├── icon48.png
        └── icon128.png
```

---

## How It Works

```
Gmail (browser)
    │
    │  User opens an email
    ▼
content.js  (MutationObserver)
    │  Extracts: subject, sender, body, URLs
    │  POST /analyze
    ▼
FastAPI Backend (localhost:5000)
    │
    ├── model.py  →  DistilBERT NLP score  (phishing probability 0-1)
    └── utils.py  →  URL heuristic score   (risk score 0-1)
                          │
                    Decision Engine
                    (70% NLP + 30% URL)
                          │
              ┌───────────┼───────────┐
           >= 0.60     >= 0.35      < 0.35
          Phishing   Suspicious     Safe
              │
              ▼
content.js injects color-coded banner into Gmail UI
    🚨 Red    = Phishing
    ⚠️ Yellow = Suspicious
    ✅ Green  = Safe
```

---

## Part 1 — Run the Python Backend

### Step 1: Install Python
Download from https://python.org (Python 3.10+ required).
Make sure to check "Add Python to PATH" during installation.

### Step 2: Install dependencies
Open a terminal in `D:\phishing-detector\backend\` and run:

```bash
py -3.14 -m pip install -r requirements.txt
```

Or just double-click `start_backend.bat` — it installs dependencies automatically.

### Step 3: Start the server

**Option A — Double-click:**
```
D:\phishing-detector\start_backend.bat
```

**Option B — Terminal:**
```bash
cd D:\phishing-detector\backend
py -3.14 -m uvicorn main:app --host 0.0.0.0 --port 5000 --reload
```

The server starts at: http://localhost:5000

### Step 4: Verify the server is running
Open your browser and visit: http://localhost:5000
You should see:
```json
{"status": "ok", "message": "AI Phishing Detector API is running."}
```

Interactive API docs: http://localhost:5000/docs

### Step 5: Run offline tests (optional)
```bash
cd D:\phishing-detector\backend
py -3.14 test_backend.py
```

### Step 6: Run live API tests (server must be running)
```bash
py -3.14 test_api_live.py
```

---

## Part 2 — Load the Chrome Extension

### Step 1: Open Chrome Extensions page
- Open Chrome
- Go to: `chrome://extensions/`
- OR: Menu (⋮) → More Tools → Extensions

### Step 2: Enable Developer Mode
- Toggle **"Developer mode"** ON (top-right corner)

### Step 3: Load the extension
- Click **"Load unpacked"**
- Browse to: `D:\phishing-detector\extension\`
- Click **"Select Folder"**

### Step 4: Verify it loaded
- You should see **"AI Phishing Detector"** in your extensions list
- The shield icon 🛡️ appears in the Chrome toolbar

### Step 5: Test it
1. Make sure the backend server is running (Step 3 above)
2. Open Gmail: https://mail.google.com
3. Click on any email
4. A colored banner appears at the top of the email:
   - ✅ Green  = Safe
   - ⚠️ Yellow = Suspicious
   - 🚨 Red    = Phishing
5. Click the shield icon in the toolbar to see the popup with confidence score

---

## API Reference

### POST /analyze

**Request:**
```json
{
  "subject": "URGENT: Verify your account",
  "sender":  "security@paypal.com.evil.xyz",
  "body":    "Your account has been suspended. Click here to verify.",
  "urls":    ["http://paypal.com.evil.xyz/login"]
}
```

**Response:**
```json
{
  "label":      "Phishing",
  "confidence": 0.7821,
  "nlp_score":  0.6500,
  "url_score":  0.9000,
  "url_count":  1
}
```

### GET /
Health check — returns `{"status": "ok"}`.

---

## AI Model Details

| Component       | Details                                              |
|-----------------|------------------------------------------------------|
| Base model      | `distilbert-base-uncased` (HuggingFace)              |
| Classification  | 2-class head (benign/phishing proxy)                 |
| Fallback        | Keyword + heuristic scorer (works offline)           |
| URL analysis    | Regex + TLD + brand impersonation + pattern matching |
| Decision fusion | 70% NLP weight + 30% URL weight                      |

### Thresholds
| Weighted Score | Label      |
|----------------|------------|
| >= 0.60        | Phishing   |
| >= 0.35        | Suspicious |
| < 0.35         | Safe       |

### Improve accuracy (optional)
Replace the base model with a phishing-specific fine-tuned checkpoint:
```python
# In model.py, change:
MODEL_NAME = "ealvaradob/bert-finetuned-phishing"
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| Banner not appearing | Make sure backend is running on port 5000 |
| "Backend error" in console | Check CORS — server must allow `*` origins |
| Extension not loading | Check `chrome://extensions/` for errors |
| Model download slow | First run downloads ~250MB from HuggingFace |
| Port 5000 in use | Change `--port 5000` to `--port 5001` and update `BACKEND_URL` in content.js |

---

## Dependencies

### Python Backend
- `fastapi` — Web framework
- `uvicorn` — ASGI server
- `transformers` — HuggingFace DistilBERT
- `torch` — PyTorch inference engine
- `pydantic` — Request/response validation

### Chrome Extension
- Manifest V3 (no external libraries — pure vanilla JS)
