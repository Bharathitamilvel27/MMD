# MMD - Malicious Message Detector Web Interface

A modern, full-featured web application for analyzing messages for phishing, malware, and security threats using VirusTotal API and Gemini LLM.

## Features

✅ **Real-time Message Analysis**
- Analyze messages for malicious intent, phishing tactics, and social engineering
- Combined scoring from Gemini LLM and VirusTotal
- Color-coded threat levels (Safe, Suspicious, Malicious)

✅ **URL & IP Reputation Checking**
- Extract and scan URLs from messages
- Check IP address reputation via VirusTotal
- Whitelisting support for trusted IPs

✅ **Smart Rate Limiting & Caching**
- Automatic rate limit handling (4 req/min, 500/day for VirusTotal)
- 24-hour result caching to preserve API quota
- Graceful degradation on quota exceeded

✅ **API Quota Dashboard**
- Real-time monitoring of VirusTotal and Gemini quotas
- Progress bars showing daily and per-minute usage
- Automatic quota reset time calculation

✅ **Analysis History**
- Stores all analyses with timestamps
- Quick access to previous results
- Clean up old analyses (keeps last 500)

✅ **Modern, Responsive UI**
- Dark theme with intuitive navigation
- Mobile-friendly design
- Real-time quota updates

## Setup

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure Environment

```bash
copy .env.example .env
```

Edit `.env` with your API keys:
```
GEMINI_API_KEY=your_gemini_api_key
VT_API_KEY=your_virustotal_api_key
```

Get your API keys from:
- **Gemini**: https://ai.google.dev/
- **VirusTotal**: https://www.virustotal.com/

### 3. Run the Application

```bash
python app.py
```

The web interface will be available at: **http://localhost:5000**

## Usage

### Analyze a Message

1. Open the application in your browser
2. Enter a message, email, or text in the analyzer field
3. Click "🔍 Analyze Message"
4. View results with:
   - Threat verdict (Safe/Suspicious/Malicious)
   - Combined threat score (0-100)
   - Gemini LLM analysis
   - VirusTotal detection stats
   - URLs and IP addresses found
   - Detailed scan results

### Monitor API Quotas

The **API Quotas** section shows real-time usage:
- **VirusTotal**: 4 requests/minute, 500/day
- **Gemini**: 15 requests/minute, 300/day (conservative)

### View Analysis History

The **Analysis History** section displays:
- Recent analyses with timestamps
- Quick verdicts and threat scores
- Click to view full details
- Delete old analyses to free space

## Project Structure

```
mmd/
├── app.py                    # Flask backend
├── main_orchestrator.py      # Main analysis pipeline
├── gemini_module.py          # Gemini LLM integration
├── vt_module.py              # VirusTotal API integration
├── rate_limiter.py           # Rate limiting & quota tracking
├── ioc_extractor.py          # URL/IP extraction
├── decision_engine.py        # Threat verdict logic
├── config.py                 # Configuration settings
├── requirements.txt          # Python dependencies
├── .env                      # API keys (create from .env.example)
├── templates/
│   └── index.html           # Web interface HTML
├── static/
│   ├── css/
│   │   └── style.css        # Styling (dark theme)
│   └── js/
│       └── app.js           # Frontend logic
└── Analysis Files (auto-generated):
    ├── analysis_history.json # Analysis history
    ├── vt_quota.json        # VT quota tracking
    ├── gemini_quota.json    # Gemini quota tracking
    └── vt_cache.json        # VT results cache
```

## API Endpoints

### POST /api/analyze
Analyze a message

**Request:**
```json
{
  "message": "Click here: https://example.com"
}
```

**Response:**
```json
{
  "success": true,
  "result": {
    "verdict": "SUSPICIOUS",
    "combined_score": 45,
    "urls_found": ["https://example.com"],
    "ips_found": [],
    "url_scans": [...],
    "ip_scans": [],
    "gemini_score": 40,
    "vt_scores": [20]
  }
}
```

### GET /api/quotas
Get current API quota status

**Response:**
```json
{
  "success": true,
  "virustotal": {
    "daily": {"used": 50, "limit": 500, "remaining": 450},
    "minute": {"used": 2, "limit": 4, "remaining": 2}
  },
  "gemini": {
    "daily": {"used": 10, "limit": 300},
    "minute": {"used": 1, "limit": 15}
  }
}
```

### GET /api/history
Get analysis history (paginated)

**Query Parameters:**
- `limit`: Results per page (default: 20)
- `offset`: Skip results (default: 0)

### GET /api/history/<id>
Get full details of a specific analysis

### DELETE /api/history/<id>
Delete an analysis from history

## Configuration

Edit `config.py` to customize:

```python
# Rate limits
VT_REQUESTS_PER_MINUTE = 4
VT_REQUESTS_PER_DAY = 500
GEMINI_REQUESTS_PER_MINUTE = 15
GEMINI_REQUESTS_PER_DAY = 300

# Caching
ENABLE_CACHE = True
CACHE_DURATION_HOURS = 24

# IP checking
CHECK_IP_ADDRESSES = True
IP_WHITELIST = ["127.0.0.1", "localhost"]
```

## Threat Scoring

The system uses a **weighted scoring model**:

- **Gemini LLM**: 60% weight (cybersecurity expert analysis)
- **VirusTotal**: 40% weight (detection ratio)

### Score Ranges

| Score Range | Status | Description |
|-----------|--------|------------|
| 0-29 | ✅ SAFE | No significant threat indicators |
| 30-59 | ⚠️ SUSPICIOUS | Some suspicious elements present |
| 60-100 | ❌ MALICIOUS | High-confidence threat detected |

## Error Handling

The system gracefully handles:

- ✅ **Rate Limit Exceeded**: Automatic waiting or cached results
- ✅ **API Timeout**: Falls back to safe defaults
- ✅ **Invalid Input**: Clear error messages
- ✅ **Network Errors**: Continues with available data

## Performance

- **Analysis Time**: 2-5 seconds (depends on API response)
- **Caching**: <100ms for cached results
- **UI Responsiveness**: Real-time updates on all sections
- **Max Message Size**: 50,000 characters

## Troubleshooting

### Quotas not updating?
- Quotas update every 30 seconds automatically
- Click "🔄 Refresh Quotas" for manual refresh

### API returns 401 error?
- Check API keys in `.env`
- Verify keys are valid at respective platforms

### Rate limit being hit?
- System automatically waits and retries
- Check quota dashboard for remaining quota
- Cache results to reduce API usage

### History not saving?
- Check file permissions in the workspace directory
- Ensure `analysis_history.json` can be created

## API Limits (Free Tier)

### VirusTotal
- Access: Standard free public API
- Rate: 4 lookups/minute
- Daily: 500 lookups/day
- Monthly: 15.5K lookups/month
- **Note**: Cannot be used in commercial products

### Gemini API
- Flash Model: 15 requests/minute, 4M tokens/day
- Standard Model: 15 requests/minute, 1.5M tokens/day
- Free tier quota applies

## Security Notes

⚠️ **Important**
- Store API keys safely in `.env`, never commit to version control
- Review analyzed messages - system is advisory only
- Use in addition to, not instead of, professional security tools
- Free tier APIs have rate limits - plan accordingly

## Development

### Running in Debug Mode
```bash
python app.py
```

App runs on `http://localhost:5000` with auto-reload.

### Database
No database required - uses JSON files for:
- Analysis history
- Rate limit quotas
- VT result cache

## Future Enhancements

- [ ] Database backend (SQLite/PostgreSQL)
- [ ] User authentication & multi-user support
- [ ] Scheduled analysis tasks
- [ ] Integration with SIEM systems
- [ ] Custom threat rules engine
- [ ] Email integration for phishing reports
- [ ] Slack/Teams bot integration
- [ ] Dark web monitoring

## License

This project is provided as-is for educational and research purposes.

## Support

For issues or questions:
1. Check the `API_RATE_LIMITING.md` documentation
2. Review error messages in the web UI
3. Check browser console for JavaScript errors
4. Verify API keys and quota status

---

**Built with ❤️ using Flask, Gemini API, and VirusTotal API**
