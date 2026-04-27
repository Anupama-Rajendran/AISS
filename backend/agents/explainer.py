import json
from agents.base import BaseAgent
from models.schemas import InputType


class ExplainerAgent(BaseAgent):
    def __init__(self):
        super().__init__("explainer_prompt.txt")

    def explain(
        self,
        content: str,
        input_type: InputType,
        analyzer_result: dict,
        rag_result: dict,
        rag_context: list[dict] | None = None,
    ) -> dict:
        # Format raw RAG documents for the Explainer so it can ground its
        # plain_english explanation in the actual retrieved evidence
        if rag_context:
            raw_docs_text = "\n\n".join(
                f"[RAG Doc {i+1}] (source: {doc.get('source', 'Unknown')}, "
                f"relevance: {doc.get('relevance_score', 0)}/100)\n{doc.get('text', '')}"
                for i, doc in enumerate(rag_context)
            )
        else:
            raw_docs_text = "No RAG documents retrieved."

        user_message = f"""
Original Content ({input_type.value}):
{content}

Analyzer Agent Findings:
{json.dumps(analyzer_result, indent=2)}

Raw RAG Knowledge Base Documents Retrieved:
{raw_docs_text}

RAG Verification Agent Findings:
{json.dumps(rag_result, indent=2)}

Skeptic Pass Applied: {rag_result.get("skeptic_pass", False)}

Synthesize all findings into the final scam report JSON.
""".strip()
        return self._call(user_message)
