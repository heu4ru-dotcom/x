"""
Vector database module for CyberGuard-AI
Implementation using ChromaDB — with safe fallback if library initialization fails.
"""

import logging
from typing import List, Dict, Any, Optional
import uuid

logger = logging.getLogger(__name__)

# ─── Safe ChromaDB Import ───
CHROMA_AVAILABLE = False
try:
    import chromadb
    CHROMA_AVAILABLE = True
except Exception as e:
    logger.error(f"⚠️ ChromaDB failed to initialize (Dependency Conflict): {e}")
    logger.warning("Proceeding with VectorDB Mock (Persistence disabled).")

class VectorDB:
    """
    Manages vector embeddings for security knowledge persistence.
    If ChromaDB is unavailable, it operates in No-Op mode.
    """
    def __init__(self, persist_directory: str = "chroma_db"):
        self.persist_directory = persist_directory
        self.client = None
        self.collection = None
        
        if CHROMA_AVAILABLE:
            try:
                self.client = chromadb.PersistentClient(path=persist_directory)
                self.collection = self.client.get_or_create_collection(
                    name="security_knowledge",
                    metadata={"hnsw:space": "cosine"}
                )
                logger.info(f"Initialized ChromaDB at {persist_directory}")
            except Exception as e:
                logger.error(f"Failed to create ChromaDB client: {e}")
        else:
            logger.warning("VectorDB initialized in MOCK mode (No-Op)")

    def add_knowledge(self, text: str, metadata: Dict[str, Any]):
        """Store encoded knowledge with metadata."""
        if not self.collection:
            logger.debug("VectorDB: add_knowledge skipped (Mock mode)")
            return

        try:
            doc_id = str(uuid.uuid4())
            self.collection.add(
                documents=[text],
                metadatas=[metadata],
                ids=[doc_id]
            )
            logger.info(f"Stored knowledge chunk: {doc_id}")
        except Exception as e:
            logger.error(f"Failed to add knowledge to ChromaDB: {e}")
        
    def search_knowledge(self, query: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Search for relevant knowledge chunks."""
        if not self.collection:
            logger.debug("VectorDB: search_knowledge skipped (Mock mode)")
            return []

        try:
            results = self.collection.query(
                query_texts=[query],
                n_results=top_k
            )
            
            formatted_results = []
            if results and results.get('documents'):
                for i in range(len(results['documents'][0])):
                    formatted_results.append({
                        "content": results['documents'][0][i],
                        "metadata": results['metadatas'][0][i],
                        "distance": results['distances'][0][i] if 'distances' in results else None
                    })
            return formatted_results
        except Exception as e:
            logger.error(f"Search failed in ChromaDB: {e}")
            return []

def get_vector_db() -> VectorDB:
    return VectorDB()
