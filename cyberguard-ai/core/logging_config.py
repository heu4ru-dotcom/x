"""
Enhanced Logging Configuration for CyberGuard-AI
Provides structured logging with automatic file rotation and formatting
"""

import logging
import logging.handlers
from pathlib import Path
from datetime import datetime

def setup_logging(log_dir: str = "logs", level=logging.INFO):
    """
    Setup comprehensive logging system with file and console output
    
    Args:
        log_dir: Directory to store log files
        level: Logging level (DEBUG, INFO, WARNING, ERROR)
    """
    
    # Create log directory
    log_path = Path(log_dir)
    log_path.mkdir(exist_ok=True)
    
    # Create formatters
    detailed_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    simple_formatter = logging.Formatter(
        '%(levelname)s - %(message)s'
    )
    
    # Get root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    
    # Remove existing handlers
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
    
    # Console Handler (INFO and above)
    import sys
    
    class UnicodeSafeFilter(logging.Filter):
        """Strip non-encodable characters for the console."""
        def filter(self, record):
            msg = record.getMessage()
            try:
                # Check if it can be encoded in the destination encoding
                encoding = getattr(sys.stdout, "encoding", "ascii") or "ascii"
                msg.encode(encoding)
            except UnicodeEncodeError:
                # Fallback: strip non-ascii
                if isinstance(record.msg, str):
                    record.msg = record.msg.encode('ascii', 'replace').decode('ascii')
                # Also handle arguments if they contain emojis
                if record.args:
                    new_args = []
                    for arg in record.args:
                        if isinstance(arg, str):
                            new_args.append(arg.encode('ascii', 'replace').decode('ascii'))
                        else:
                            new_args.append(arg)
                    record.args = tuple(new_args)
            return True

    console_handler = logging.StreamHandler(sys.stdout)
    if sys.platform == 'win32':
        console_handler.addFilter(UnicodeSafeFilter())
        try:
            if hasattr(sys.stdout, 'reconfigure'):
                sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(simple_formatter)
    root_logger.addHandler(console_handler)
    
    # File Handler - Main Log (rotates daily)
    main_log_file = log_path / f"cyberguard_{datetime.now().strftime('%Y%m%d')}.log"
    file_handler = logging.handlers.RotatingFileHandler(
        main_log_file,
        maxBytes=10*1024*1024,  # 10MB
        backupCount=5
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(detailed_formatter)
    root_logger.addHandler(file_handler)
    
    # File Handler - Health Checks
    health_log_file = log_path / "health_checks.log"
    health_handler = logging.handlers.RotatingFileHandler(
        health_log_file,
        maxBytes=5*1024*1024,  # 5MB
        backupCount=3
    )
    health_handler.setLevel(logging.INFO)
    health_handler.setFormatter(detailed_formatter)
    
    health_logger = logging.getLogger("HealthCheck")
    health_logger.addHandler(health_handler)
    
    # File Handler - API Requests
    api_log_file = log_path / "api_requests.log"
    api_handler = logging.handlers.RotatingFileHandler(
        api_log_file,
        maxBytes=5*1024*1024,  # 5MB
        backupCount=3
    )
    api_handler.setLevel(logging.INFO)
    api_handler.setFormatter(detailed_formatter)
    
    api_logger = logging.getLogger("APIRequests")
    api_logger.addHandler(api_handler)
    
    # File Handler - Errors
    error_log_file = log_path / "errors.log"
    error_handler = logging.handlers.RotatingFileHandler(
        error_log_file,
        maxBytes=5*1024*1024,  # 5MB
        backupCount=3
    )
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(detailed_formatter)
    root_logger.addHandler(error_handler)
    
    # Create specific loggers
    loggers = {
        'CyberGuard': logging.DEBUG,
        'HealthCheck': logging.DEBUG,
        'APIRequests': logging.DEBUG,
        'Ollama': logging.DEBUG,
        'Database': logging.DEBUG,
        'Telegram': logging.DEBUG,
    }
    
    for logger_name, logger_level in loggers.items():
        logger = logging.getLogger(logger_name)
        logger.setLevel(logger_level)
    
    # Log initialization - ASCII ONLY for Windows compatibility (R3.5)
    root_logger.info("=" * 80)
    root_logger.info("CyberGuard-AI Logging System Initialized")
    root_logger.info(f"Log Directory: {log_path.absolute()}")
    root_logger.info(f"Log Level: {logging.getLevelName(level)}")
    root_logger.info("=" * 80)
    
    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Get a logger instance with the given name"""
    return logging.getLogger(name)
