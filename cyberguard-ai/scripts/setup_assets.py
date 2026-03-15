import os
import urllib.request
import logging

# Configure paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "ui", "web", "static")
SWAGGER_DIR = os.path.join(STATIC_DIR, "swagger-ui")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("setup_assets")

ASSETS = {
    # Swagger UI
    "swagger-ui-bundle.js": "https://unpkg.com/swagger-ui-dist@5.9.1/swagger-ui-bundle.js",
    "swagger-ui-standalone-preset.js": "https://unpkg.com/swagger-ui-dist@5.9.1/swagger-ui-standalone-preset.js",
    "swagger-ui.css": "https://unpkg.com/swagger-ui-dist@5.9.1/swagger-ui.css",
    "favicon-32x32.png": "https://unpkg.com/swagger-ui-dist@5.9.1/favicon-32x32.png",
    "favicon-16x16.png": "https://unpkg.com/swagger-ui-dist@5.9.1/favicon-16x16.png"
}

def download_assets():
    """Download assets for local hosting."""
    if not os.path.exists(SWAGGER_DIR):
        os.makedirs(SWAGGER_DIR)
        logger.info(f"Created directory: {SWAGGER_DIR}")
    
    for filename, url in ASSETS.items():
        filepath = os.path.join(SWAGGER_DIR, filename)
        if os.path.exists(filepath):
            logger.info(f"Skipping {filename} (already exists)")
            continue
            
        logger.info(f"Downloading {filename}...")
        try:
            urllib.request.urlretrieve(url, filepath)
            logger.info(f"Successfully downloaded {filename}")
        except Exception as e:
            logger.error(f"Failed to download {filename}: {e}")
            
    # app.css is assumed to be created manually or by another tool
    css_path = os.path.join(STATIC_DIR, "app.css")
    if not os.path.exists(css_path):
        logger.warning(f"Warning: {css_path} not found. Please create it or it will be missing.")

if __name__ == "__main__":
    download_assets()
