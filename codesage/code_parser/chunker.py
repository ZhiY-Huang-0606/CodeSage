"""Code chunking strategies for RAG."""

from codesage.code_parser import get_parser


class CodeChunker:
    """Split code into semantic chunks for embedding."""

    def __init__(self, chunk_size: int = 512, chunk_overlap: int = 64):
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self.parser = get_parser()

    def chunk_file(self, filepath: str) -> list[dict]:
        """Chunk a file by functions with context."""
        analysis = self.parser.parse_file(filepath)
        if not analysis:
            return self._chunk_by_lines(filepath)

        chunks = []
        for func in analysis.functions:
            chunks.append({
                "type": "function",
                "name": func.name,
                "language": analysis.language,
                "filepath": filepath,
                "start_line": func.start_line,
                "end_line": func.end_line,
                "content": func.source_code,
                "metadata": {
                    "has_sql": func.has_database_query,
                    "has_file_op": func.has_file_operation,
                    "has_network": func.has_network_call,
                    "has_user_input": func.has_user_input,
                    "calls": func.calls,
                    "parameters": func.parameters,
                },
            })
        return chunks

    def _chunk_by_lines(self, filepath: str) -> list[dict]:
        """Fallback: chunk by lines."""
        return self.parser.get_code_chunks(filepath, self.chunk_size)
