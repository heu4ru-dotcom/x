"""
Health Check Module - System Status Monitoring
Provides comprehensive system status checks for all dependencies
"""

import asyncio
import logging
import aiohttp
import time
from typing import Dict, Any, List
from datetime import datetime

logger = logging.getLogger("HealthCheck")

class SystemHealthCheck:
    """Monitor and report system component health"""
    
    def __init__(self):
        self.checks = {}
        self.last_check_time = None
        self.history: List[Dict] = []
        
    async def check_ollama(self) -> Dict[str, Any]:
        """Check Ollama API connectivity and available models"""
        try:
            start_time = time.time()
            async with aiohttp.ClientSession() as session:
                async with session.get('http://localhost:11434/api/tags', timeout=aiohttp.ClientTimeout(total=5)) as resp:
                    elapsed = time.time() - start_time
                    if resp.status == 200:
                        data = await resp.json()
                        models_count = len(data.get('models', []))
                        logger.info(f"✓ Ollama: OK ({models_count} models, {elapsed:.2f}s)")
                        return {
                            'status': 'online',
                            'endpoint': 'http://localhost:11434',
                            'models': models_count,
                            'response_time_ms': int(elapsed * 1000),
                            'error': None
                        }
                    else:
                        logger.warning(f"✗ Ollama: Status {resp.status}")
                        return {
                            'status': 'error',
                            'endpoint': 'http://localhost:11434',
                            'response_time_ms': int(elapsed * 1000),
                            'error': f"HTTP {resp.status}"
                        }
        except asyncio.TimeoutError:
            logger.error("✗ Ollama: Connection timeout")
            return {
                'status': 'timeout',
                'endpoint': 'http://localhost:11434',
                'error': 'Connection timeout'
            }
        except Exception as e:
            logger.error(f"✗ Ollama: {str(e)}")
            return {
                'status': 'offline',
                'endpoint': 'http://localhost:11434',
                'error': str(e)
            }
    
    async def check_database(self) -> Dict[str, Any]:
        """Check database connectivity"""
        try:
            from storage.database import get_db
            start_time = time.time()
            db = get_db()
            
            # Simple query to test connection
            result = db.execute("SELECT 1").fetchone()
            elapsed = time.time() - start_time
            
            if result:
                logger.info(f"✓ Database: OK ({elapsed:.2f}s)")
                return {
                    'status': 'online',
                    'type': 'SQLite',
                    'response_time_ms': int(elapsed * 1000),
                    'error': None
                }
            else:
                logger.warning("✗ Database: Query failed")
                return {
                    'status': 'error',
                    'type': 'SQLite',
                    'error': 'Query execution failed'
                }
        except Exception as e:
            logger.error(f"✗ Database: {str(e)}")
            return {
                'status': 'offline',
                'type': 'SQLite',
                'error': str(e)
            }
    
    async def check_telegram_2fa(self) -> Dict[str, Any]:
        """Check Telegram 2FA configuration"""
        try:
            import os
            from core.telegram_2fa import _app, TELEGRAM_BOT_TOKEN
            
            token_set = bool(TELEGRAM_BOT_TOKEN and len(TELEGRAM_BOT_TOKEN) > 5)
            app_initialized = _app is not None
            
            if token_set and app_initialized:
                logger.info("✓ Telegram 2FA: Configured & Running")
                return {
                    'status': 'online',
                    'configured': True,
                    'app_running': True,
                    'error': None
                }
            elif token_set:
                logger.info("✓ Telegram 2FA: Configured (not running)")
                return {
                    'status': 'idle',
                    'configured': True,
                    'app_running': False,
                    'error': 'App not initialized'
                }
            else:
                logger.warning("⚠ Telegram 2FA: Not configured (token missing)")
                return {
                    'status': 'offline',
                    'configured': False,
                    'app_running': False,
                    'error': 'CG_TELEGRAM_BOT_TOKEN not set'
                }
        except Exception as e:
            logger.error(f"✗ Telegram 2FA: {str(e)}")
            return {
                'status': 'error',
                'configured': False,
                'error': str(e)
            }
    
    async def check_gemini_api(self) -> Dict[str, Any]:
        """Check Gemini API configuration"""
        try:
            import os
            gemini_key = os.environ.get("CG_GEMINI_API_KEY", "")
            
            if gemini_key and len(gemini_key) > 10:
                logger.info("✓ Gemini API: Configured")
                return {
                    'status': 'online',
                    'configured': True,
                    'key_length': len(gemini_key),
                    'error': None
                }
            else:
                logger.warning("⚠ Gemini API: Not configured (key missing)")
                return {
                    'status': 'offline',
                    'configured': False,
                    'error': 'CG_GEMINI_API_KEY not set'
                }
        except Exception as e:
            logger.error(f"✗ Gemini API: {str(e)}")
            return {
                'status': 'error',
                'configured': False,
                'error': str(e)
            }
    
    async def check_redis(self) -> Dict[str, Any]:
        """Check Redis connectivity (if available)"""
        try:
            import redis
            import os
            
            redis_url = os.environ.get("CG_REDIS_URL", "redis://localhost:6379")
            
            try:
                # Try to connect
                r = redis.from_url(redis_url, decode_responses=True)
                start_time = time.time()
                r.ping()
                elapsed = time.time() - start_time
                
                logger.info(f"✓ Redis: OK ({elapsed:.2f}s)")
                return {
                    'status': 'online',
                    'url': redis_url,
                    'response_time_ms': int(elapsed * 1000),
                    'error': None
                }
            except redis.ConnectionError:
                logger.warning("⚠ Redis: Not available (optional)")
                return {
                    'status': 'unavailable',
                    'url': redis_url,
                    'error': 'Redis not running (optional component)'
                }
        except ImportError:
            logger.info("ℹ Redis: Not installed (optional)")
            return {
                'status': 'unavailable',
                'error': 'Redis package not installed'
            }
        except Exception as e:
            logger.warning(f"⚠ Redis: {str(e)}")
            return {
                'status': 'error',
                'error': str(e)
            }
    
    async def run_all_checks(self) -> Dict[str, Any]:
        """Run all health checks concurrently"""
        logger.info("=" * 60)
        logger.info("🔍 RUNNING SYSTEM HEALTH CHECKS")
        logger.info("=" * 60)
        
        start_time = time.time()
        
        # Run all checks concurrently
        results = await asyncio.gather(
            self.check_ollama(),
            self.check_database(),
            self.check_telegram_2fa(),
            self.check_gemini_api(),
            self.check_redis()
        )
        
        elapsed = time.time() - start_time
        
        # Compile results
        health_status = {
            'timestamp': datetime.now().isoformat(),
            'total_checks': 5,
            'components': {
                'ollama': results[0],
                'database': results[1],
                'telegram_2fa': results[2],
                'gemini_api': results[3],
                'redis': results[4]
            },
            'check_duration_ms': int(elapsed * 1000),
            'overall_status': 'healthy' if self._is_healthy(results) else 'degraded'
        }
        
        # Log summary
        online_count = sum(1 for r in results if r.get('status') == 'online')
        logger.info(f"✅ Components Online: {online_count}/5")
        logger.info(f"⏱️  Check Duration: {elapsed:.2f}s")
        logger.info(f"🔗 Overall Status: {health_status['overall_status'].upper()}")
        logger.info("=" * 60)
        
        # Store in history
        self.history.append(health_status)
        self.last_check_time = datetime.now()
        
        return health_status
    
    def _is_healthy(self, results: List[Dict]) -> bool:
        """Determine if system is healthy"""
        # Critical components
        critical = [results[0], results[1]]  # Ollama and Database
        
        # At least one of critical must be online
        critical_ok = any(r.get('status') == 'online' for r in critical)
        
        return critical_ok
    
    def get_history(self, limit: int = 10) -> List[Dict]:
        """Get recent health check history"""
        return self.history[-limit:]


# Global instance
health_check = SystemHealthCheck()
