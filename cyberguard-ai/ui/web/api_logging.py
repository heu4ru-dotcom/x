"""
API Request Logging Middleware
Tracks all API requests and responses
"""

import logging
import time
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

logger = logging.getLogger("APIRequests")

class APILoggingMiddleware(BaseHTTPMiddleware):
    """Log all API requests and responses"""
    
    async def dispatch(self, request: Request, call_next) -> Response:
        # Log request
        start_time = time.time()
        
        # Skip logging for static files and health checks
        if request.url.path.startswith(('/static', '/docs', '/openapi')):
            return await call_next(request)
        
        # Get request info
        method = request.method
        path = request.url.path
        client_ip = request.client.host if request.client else "unknown"
        
        try:
            # Process request
            response = await call_next(request)
            
            # Calculate duration
            duration_ms = (time.time() - start_time) * 1000
            
            # Log response
            status_code = response.status_code
            log_level = logging.ERROR if status_code >= 500 else logging.WARNING if status_code >= 400 else logging.INFO
            
            logger.log(
                log_level,
                f"{method:6} {path:40} {status_code} {duration_ms:7.2f}ms {client_ip}"
            )
            
            return response
            
        except Exception as e:
            duration_ms = (time.time() - start_time) * 1000
            logger.error(
                f"{method:6} {path:40} 500 {duration_ms:7.2f}ms {client_ip} | Error: {str(e)}"
            )
            raise
