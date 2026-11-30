# 🚀 Getting Started with MMD Web App

Welcome to **MMD - Malicious Message Detector**! This guide will help you get the web interface up and running in minutes.

## 📋 Prerequisites

- **Python 3.8+** - Download from [python.org](https://www.python.org/)
- **API Keys** (both free):
  - [Gemini API](https://ai.google.dev/) - for LLM analysis
  - [VirusTotal API](https://www.virustotal.com/) - for URL/IP reputation

## ⚡ Quick Start (3 Steps)

### Step 1: Get Your API Keys

#### Gemini API
1. Go to [ai.google.dev](https://ai.google.dev/)
2. Click **"Get API Key"** button
3. Create a new project or use existing one
4. Copy your API key

#### VirusTotal API
1. Go to [virustotal.com](https://www.virustotal.com/)
2. Sign up for a free account
3. Go to your profile → **API Key**
4. Copy your API key (free tier is fine)

### Step 2: Configure Environment

1. In the `mmd` folder, copy the example file:
   ```bash
   copy .env.example .env
   ```

2. Edit `.env` and paste your API keys:
   ```
   GEMINI_API_KEY=your_gemini_key_here
   VT_API_KEY=your_virustotal_key_here
   ```

3. Save the file (`Ctrl+S`)

### Step 3: Run the Application

#### Option A: Quick Start Script (Windows)
```bash
start_web_app.bat
```

#### Option B: Manual Start
```bash
pip install -r requirements.txt
python app.py
```

## 🌐 Access the Web Interface

Once the app is running, open your browser and go to:

```
http://localhost:5000
```

You should see the MMD interface!

## 🎯 Basic Usage

### 1. Analyze a Message

- Paste a message, email, or text in the analyzer
- Click **🔍 Analyze Message**
- Results appear instantly

### 2. Understand the Verdict

| Verdict | Score | Meaning |
|---------|-------|---------|
| ✅ **SAFE** | 0-29 | No threat indicators |
| ⚠️ **SUSPICIOUS** | 30-59 | Some red flags present |
| ❌ **MALICIOUS** | 60-100 | Likely threat detected |

### 3. Check API Quotas

The **API Quotas** section shows:
- **VirusTotal**: 4 requests/minute, 500 requests/day
- **Gemini**: 15 requests/minute, 300 requests/day

⚡ **Tip**: Results are cached for 24 hours, reducing quota usage!

### 4. Review History

Previous analyses appear in the **Analysis History** section:
- Click any entry to view full details
- Delete old entries to free up space
- Keeps last 500 analyses

## 📊 What Gets Analyzed?

✅ **Message Content**
- Phishing tactics
- Urgency/pressure language
- Suspicious requests

✅ **URLs**
- Malware detection
- Phishing site detection
- VirusTotal reputation score

✅ **IP Addresses**
- Reputation checking
- Whitelist support (trusted IPs)
- Geolocation context

## ⚙️ Configuration

### Change Analysis Settings

Edit `config.py` to customize:

```python
# Change rate limits if using paid API
VT_REQUESTS_PER_MINUTE = 4
VT_REQUESTS_PER_DAY = 500

# Disable caching to always fetch fresh data
ENABLE_CACHE = False
CACHE_DURATION_HOURS = 24

# Whitelist trusted IPs
IP_WHITELIST = ["127.0.0.1", "localhost", "192.168.1.1"]
```

### Change UI Settings

Edit `static/css/style.css` to customize colors and fonts.

## 🐛 Troubleshooting

### "ModuleNotFoundError: No module named 'flask'"

**Solution**: Install dependencies
```bash
pip install -r requirements.txt
```

### "Error: Invalid API key" or "401 Unauthorized"

**Solutions**:
1. Double-check your API keys in `.env`
2. Verify keys are valid at:
   - [Gemini console](https://ai.google.dev/)
   - [VirusTotal settings](https://www.virustotal.com/gui/home/upload)

### "Address already in use"

**Solution**: Flask is already running. Either:
- Stop the existing instance (Ctrl+C)
- Change port in `app.py`: `app.run(..., port=5001)`

### API Quotas show "0/500"

**Solution**: This is normal! Quotas are tracked per calendar day and reset at UTC midnight.

### History not saving

**Solutions**:
1. Check if `analysis_history.json` can be created
2. Verify you have write permissions in the folder
3. Try running as administrator

### Analyses take too long

**Possible causes**:
- VirusTotal API slow response (check VT status)
- Gemini API rate limited (check quota)
- Network latency

**Solution**: Results are cached for 24 hours - repeat analyses are instant!

## 📚 Advanced Features

### Export Results

Results are auto-saved to `analysis_history.json` containing:
- Full analysis details
- Scores and verdicts
- Timestamp and ID
- URL/IP scan results

You can parse this JSON manually or integrate with other tools.

### Terminal Analysis

Run analyses from command line (without web UI):

```bash
python main_orchestrator.py
# Enter message when prompted
```

### Batch Analysis

Create a simple Python script:

```python
from main_orchestrator import analyze_message

messages = [
    "Message 1 to analyze",
    "Message 2 to analyze",
    # ... more messages
]

for msg in messages:
    result = analyze_message(msg)
    print(f"{msg}: {result['analysis']['status']}")
```

## 🔒 Security Notes

⚠️ **Important**:
- Keep `.env` file secure - **never commit it to git**
- API keys are sensitive credentials
- The system is advisory - use alongside professional security tools
- Free tier APIs have rate limits

## 📈 Understanding Scores

### Gemini LLM Score (60% weight)
- Analyzes message for phishing/malware intent
- Looks for suspicious language/urgency
- 0-100 scale

### VirusTotal Score (40% weight)
- Checks URLs against 90+ security engines
- IP reputation from multiple sources
- 0-100 detection ratio

### Combined Score
```
Final = (Gemini × 0.6) + (VT × 0.4)
```

## 🚦 API Rate Limits

Both APIs have free tier limits:

### VirusTotal (Free)
- 4 lookups/minute
- 500 lookups/day
- 15.5K lookups/month
- Cannot use in commercial products

### Gemini (Free)
- 15 requests/minute
- 1.5M tokens/day
- Free tier for learning/development

**💡 Tip**: The system automatically:
- Waits when hitting per-minute limits
- Returns cached results to save quota
- Uses safe defaults if quota exceeded

## 📞 Getting Help

1. **Check the documentation**:
   - `README_WEB_APP.md` - Full feature guide
   - `API_RATE_LIMITING.md` - API and limit details

2. **Review error messages**:
   - Web UI shows clear error messages
   - Browser console (F12) shows JavaScript errors

3. **Check API status**:
   - [Gemini status](https://status.cloud.google.com/)
   - [VirusTotal status](https://twitter.com/virustotal)

## 🎓 Learning Resources

- [Flask Documentation](https://flask.palletsprojects.com/)
- [Gemini API Docs](https://ai.google.dev/docs)
- [VirusTotal API Guide](https://developers.virustotal.com/reference)

## 🚀 Next Steps

1. **Customize** - Modify colors, add company logo
2. **Integrate** - Connect to email/Slack for alerts
3. **Monitor** - Track phishing attempts over time
4. **Upgrade** - Get paid API tier for higher limits

## 💡 Pro Tips

✨ **Cache Results**: Re-check same message later - instant results!

✨ **Batch Analysis**: Check multiple messages to avoid rate limits

✨ **Monitor Quotas**: Check remaining quota before heavy analysis

✨ **Report Issues**: Save suspicious messages for review

✨ **Use Responsibly**: System is advisory - verify threats independently

---

**Enjoy using MMD!** 🛡️

If you have questions or issues, refer to the documentation files or API provider's support resources.
