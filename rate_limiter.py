# rate_limiter.py

import time
from collections import deque
from datetime import datetime, timedelta
from threading import Lock
import json
from pathlib import Path


class RateLimiter:
    """
    Handles request rate limiting with per-minute and per-day quotas.
    Thread-safe implementation with persistent quota tracking.
    """

    def __init__(self, requests_per_minute: int, requests_per_day: int, quota_file: str = None):
        self.requests_per_minute = requests_per_minute
        self.requests_per_day = requests_per_day
        self.quota_file = quota_file or "quota_tracker.json"
        
        # In-memory tracking
        self.minute_queue = deque()  # Recent requests (last 60 seconds)
        self.daily_count = 0
        self.daily_reset_time = datetime.now()
        
        self.lock = Lock()
        # Load persistent quota data
        self._load_quota()

    def _load_quota(self):
        """Load quota data from file if it exists."""
        if Path(self.quota_file).exists():
            try:
                with open(self.quota_file, 'r') as f:
                    data = json.load(f)
                    self.daily_count = data.get('daily_count', 0)
                    reset_time_str = data.get('daily_reset_time')
                    if reset_time_str:
                        self.daily_reset_time = datetime.fromisoformat(reset_time_str)
                    
                    # Check if day has changed
                    if datetime.now().date() > self.daily_reset_time.date():
                        self.daily_count = 0
                        self.daily_reset_time = datetime.now()
            except Exception as e:
                print(f"Warning: Could not load quota file: {e}")

    def _save_quota(self):
        """Persist quota data to file."""
        try:
            with open(self.quota_file, 'w') as f:
                json.dump({
                    'daily_count': self.daily_count,
                    'daily_reset_time': self.daily_reset_time.isoformat(),
                    'timestamp': datetime.now().isoformat()
                }, f, indent=2)
        except Exception as e:
            print(f"Warning: Could not save quota file: {e}")

    def check_rate_limit(self) -> dict:
        """
        Check if request is allowed.
        Returns: {
            'allowed': bool,
            'wait_time': float (seconds to wait if not allowed),
            'daily_remaining': int,
            'minute_remaining': int,
            'reason': str (if not allowed)
        }
        """
        with self.lock:
            now = time.time()
            
            # Clean old entries (older than 60 seconds)
            while self.minute_queue and self.minute_queue[0] < now - 60:
                self.minute_queue.popleft()
            
            # Check if day has reset
            if datetime.now().date() > self.daily_reset_time.date():
                self.daily_count = 0
                self.daily_reset_time = datetime.now()

            # Check daily quota
            if self.daily_count >= self.requests_per_day:
                reset_time = self.daily_reset_time + timedelta(days=1)
                wait_seconds = (reset_time - datetime.now()).total_seconds()
                return {
                    'allowed': False,
                    'wait_time': max(0, wait_seconds),
                    'daily_remaining': 0,
                    'minute_remaining': self.requests_per_minute - len(self.minute_queue),
                    'reason': f'Daily quota exceeded. Reset in {wait_seconds:.0f}s'
                }

            # Check per-minute quota
            if len(self.minute_queue) >= self.requests_per_minute:
                oldest_request = self.minute_queue[0]
                wait_time = 60 - (now - oldest_request)
                return {
                    'allowed': False,
                    'wait_time': wait_time,
                    'daily_remaining': self.requests_per_day - self.daily_count,
                    'minute_remaining': 0,
                    'reason': f'Rate limit exceeded. Wait {wait_time:.1f}s'
                }

            # Request is allowed
            self.minute_queue.append(now)
            self.daily_count += 1
            self._save_quota()
            
            return {
                'allowed': True,
                'wait_time': 0,
                'daily_remaining': self.requests_per_day - self.daily_count,
                'minute_remaining': self.requests_per_minute - len(self.minute_queue),
                'reason': None
            }

    def wait_if_needed(self) -> dict:
        """
        Check rate limit and wait if necessary.
        Returns the check_rate_limit result.
        """
        result = self.check_rate_limit()
        if not result['allowed']:
            wait_time = result['wait_time']
            print(f"⏳ Rate limit: {result['reason']}")
            print(f"   Waiting {wait_time:.1f} seconds...")
            time.sleep(wait_time)
            return self.check_rate_limit()
        return result

    def get_status(self) -> dict:
        """Get current quota status without attempting a request."""
        with self.lock:
            # Check if day has reset
            if datetime.now().date() > self.daily_reset_time.date():
                self.daily_count = 0
                self.daily_reset_time = datetime.now()
            
            while self.minute_queue and time.time() - self.minute_queue[0] > 60:
                self.minute_queue.popleft()
            
            return {
                'daily_used': self.daily_count,
                'daily_limit': self.requests_per_day,
                'daily_remaining': self.requests_per_day - self.daily_count,
                'minute_used': len(self.minute_queue),
                'minute_limit': self.requests_per_minute,
                'minute_remaining': self.requests_per_minute - len(self.minute_queue),
                'daily_reset': (self.daily_reset_time + timedelta(days=1)).isoformat()
            }
