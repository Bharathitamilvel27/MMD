# app.py - Flask backend for MMD

from flask import Flask, render_template, request, jsonify
from main_orchestrator import analyze_message
from vt_module import get_vt_quota_status
from gemini_module import get_gemini_quota_status
import json
from datetime import datetime
from pathlib import Path

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max request

# History file
HISTORY_FILE = "analysis_history.json"


def load_history():
    """Load analysis history from file."""
    if Path(HISTORY_FILE).exists():
        try:
            with open(HISTORY_FILE, 'r') as f:
                return json.load(f)
        except:
            return []
    return []


def save_analysis(result):
    """Save analysis to history."""
    history = load_history()
    
    # Add timestamp and ID
    analysis_record = {
        "id": len(history) + 1,
        "timestamp": datetime.now().isoformat(),
        "message": result.get('input_message', ''),
        "verdict": result.get('analysis', {}).get('status', 'UNKNOWN'),
        "score": result.get('analysis', {}).get('combined_score', 0),
        "urls_count": len(result.get('urls_found', [])),
        "ips_count": len(result.get('ip_addresses_found', [])),
        "full_result": result
    }
    
    history.append(analysis_record)
    
    # Keep only last 500 analyses
    if len(history) > 500:
        history = history[-500:]
    
    try:
        with open(HISTORY_FILE, 'w') as f:
            json.dump(history, f, indent=2)
    except Exception as e:
        print(f"Warning: Could not save history: {e}")
    
    return analysis_record


@app.route('/')
def index():
    """Render main page."""
    return render_template('index.html')


@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    """Analyze message and return results."""
    try:
        data = request.get_json()
        message = data.get('message', '').strip()
        
        if not message:
            return jsonify({
                'error': 'Empty message',
                'success': False
            }), 400
        
        if len(message) > 50000:
            return jsonify({
                'error': 'Message too long (max 50000 characters)',
                'success': False
            }), 400
        
        # Analyze message
        result = analyze_message(message)
        
        # Save to history
        record = save_analysis(result)
        
        return jsonify({
            'success': True,
            'result': {
                'id': record['id'],
                'verdict': result['analysis']['status'],
                'combined_score': result['analysis']['combined_score'],
                'confidence': result['analysis'].get('confidence', 'medium'),
                'urls_found': result['urls_found'],
                'ips_found': result['ip_addresses_found'],
                'url_scans': result['url_scans'],
                'ip_scans': result['ip_scans'],
                'gemini_score': result['analysis']['gemini_score'],
                'vt_scores': result['analysis']['vt_scores'],
                'vt_max': result['analysis']['vt_max'],
                'timestamp': record['timestamp']
            }
        })
    
    except Exception as e:
        return jsonify({
            'error': str(e),
            'success': False
        }), 500


@app.route('/api/quotas', methods=['GET'])
def api_quotas():
    """Get current API quota status."""
    try:
        vt_quota = get_vt_quota_status()
        gemini_quota = get_gemini_quota_status()
        
        return jsonify({
            'success': True,
            'virustotal': {
                'daily': {
                    'used': vt_quota['daily_used'],
                    'limit': vt_quota['daily_limit'],
                    'remaining': vt_quota['daily_remaining'],
                    'percentage': int((vt_quota['daily_used'] / vt_quota['daily_limit']) * 100) if vt_quota['daily_limit'] > 0 else 0
                },
                'minute': {
                    'used': vt_quota['minute_used'],
                    'limit': vt_quota['minute_limit'],
                    'remaining': vt_quota['minute_remaining'],
                    'percentage': int((vt_quota['minute_used'] / vt_quota['minute_limit']) * 100) if vt_quota['minute_limit'] > 0 else 0
                },
                'reset': vt_quota['daily_reset']
            },
            'gemini': {
                'daily': {
                    'used': gemini_quota['daily_used'],
                    'limit': gemini_quota['daily_limit'],
                    'remaining': gemini_quota['daily_remaining'],
                    'percentage': int((gemini_quota['daily_used'] / gemini_quota['daily_limit']) * 100) if gemini_quota['daily_limit'] > 0 else 0
                },
                'minute': {
                    'used': gemini_quota['minute_used'],
                    'limit': gemini_quota['minute_limit'],
                    'remaining': gemini_quota['minute_remaining'],
                    'percentage': int((gemini_quota['minute_used'] / gemini_quota['minute_limit']) * 100) if gemini_quota['minute_limit'] > 0 else 0
                },
                'reset': gemini_quota['daily_reset']
            }
        })
    except Exception as e:
        return jsonify({
            'error': str(e),
            'success': False
        }), 500


@app.route('/api/history', methods=['GET'])
def api_history():
    """Get analysis history."""
    try:
        limit = request.args.get('limit', default=20, type=int)
        offset = request.args.get('offset', default=0, type=int)
        
        history = load_history()
        
        # Return latest first
        history = list(reversed(history))
        
        # Get summaries only
        summaries = [{
            'id': h['id'],
            'timestamp': h['timestamp'],
            'message': h['message'][:100] + ('...' if len(h['message']) > 100 else ''),
            'verdict': h['verdict'],
            'score': h['score'],
            'urls_count': h['urls_count'],
            'ips_count': h['ips_count']
        } for h in history[offset:offset+limit]]
        
        return jsonify({
            'success': True,
            'history': summaries,
            'total': len(history)
        })
    except Exception as e:
        return jsonify({
            'error': str(e),
            'success': False
        }), 500


@app.route('/api/history/<int:analysis_id>', methods=['GET'])
def api_history_detail(analysis_id):
    """Get full analysis from history."""
    try:
        history = load_history()
        
        for record in history:
            if record['id'] == analysis_id:
                return jsonify({
                    'success': True,
                    'result': record['full_result']
                })
        
        return jsonify({
            'error': 'Analysis not found',
            'success': False
        }), 404
    except Exception as e:
        return jsonify({
            'error': str(e),
            'success': False
        }), 500


@app.route('/api/history/<int:analysis_id>', methods=['DELETE'])
def api_history_delete(analysis_id):
    """Delete an analysis from history."""
    try:
        history = load_history()
        new_history = [h for h in history if h['id'] != analysis_id]
        
        if len(new_history) == len(history):
            return jsonify({
                'error': 'Analysis not found',
                'success': False
            }), 404
        
        try:
            with open(HISTORY_FILE, 'w') as f:
                json.dump(new_history, f, indent=2)
        except Exception as e:
            print(f"Warning: Could not save history: {e}")
        
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({
            'error': str(e),
            'success': False
        }), 500


@app.route('/api/health', methods=['GET'])
def api_health():
    """Health check endpoint."""
    return jsonify({
        'status': 'ok',
        'timestamp': datetime.now().isoformat()
    })


# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found', 'success': False}), 404


@app.errorhandler(500)
def server_error(error):
    return jsonify({'error': 'Internal server error', 'success': False}), 500


if __name__ == '__main__':
    app.run(debug=True, host='127.0.0.1', port=5000)
