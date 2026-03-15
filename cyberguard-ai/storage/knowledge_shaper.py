"""
Knowledge Shaper: Tool to ingest documents (PDF/Text) into ChromaDB.
"""

import os
try:
    import PyPDF2
    _HAS_PYPDF2 = True
except ImportError:
    _HAS_PYPDF2 = False
from typing import List, Dict, Any
from storage.vector_db import get_vector_db
import logging

logger = logging.getLogger(__name__)

class KnowledgeShaper:
    def __init__(self):
        self.db = get_vector_db()

    def ingest_text_file(self, file_path: str):
        """Read a text file and store it in segments."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Simple chunking by paragraph or fixed size
            chunks = [content[i:i+1000] for i in range(0, len(content), 800)]
            
            for i, chunk in enumerate(chunks):
                self.db.add_knowledge(
                    text=chunk,
                    metadata={"source": os.path.basename(file_path), "chunk": i, "type": "document"}
                )
            logger.info(f"Ingested text file: {file_path}")
        except Exception as e:
            logger.error(f"Failed to ingest text file {file_path}: {e}")

    def ingest_pdf_file(self, file_path: str):
        """Read a PDF file and store it in segments."""
        try:
            reader = PyPDF2.PdfReader(file_path)
            for page_num, page in enumerate(reader.pages):
                text = page.extract_text()
                if text.strip():
                    self.db.add_knowledge(
                        text=text,
                        metadata={"source": os.path.basename(file_path), "page": page_num, "type": "document"}
                    )
            logger.info(f"Ingested PDF file: {file_path}")
        except Exception as e:
            logger.error(f"Failed to ingest PDF file {file_path}: {e}")

    def ingest_directory(self, directory_path: str):
        """Ingest all supported files in a directory."""
        for root, dirs, files in os.walk(directory_path):
            for file in files:
                full_path = os.path.join(root, file)
                if file.endswith('.txt'):
                    self.ingest_text_file(full_path)
                elif file.endswith('.pdf'):
                    self.ingest_pdf_file(full_path)

def get_shaper() -> KnowledgeShaper:
    return KnowledgeShaper()
