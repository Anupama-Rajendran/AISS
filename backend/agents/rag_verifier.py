import json
from agents.base import BaseAgent
from models.schemas import InputType


class RAGVerificationAgent(BaseAgent):
    def __init__(self):
        super().__init__("rag_verification_prompt.txt")

    def verify(
        self,
        content: str,
        input_type: InputType,
        analyzer_result: dict,
        rag_context: list[dict],
    ) -> dict:
        rag_context_text = "\n\n".join(
            f"[Source {i+1}] {doc.get('source', 'Unknown')}:\n{doc.get('text', '')}"
            for i, doc in enumerate(rag_context)
        ) if rag_context else "No matching entries found in the scam knowledge base."

        user_message = f"""
Original Content ({input_type.value}):
{content}

Analyzer Agent Findings:
{json.dumps(analyzer_result, indent=2)}

Retrieved RAG Context:
{rag_context_text}

Cross-reference the findings against the RAG context and produce your verification report.
""".strip()
        return self._call(user_message)
