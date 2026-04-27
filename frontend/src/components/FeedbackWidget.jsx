import { useState } from "react";
import { ThumbsUp, ThumbsDown, CheckCircle, Loader2 } from "lucide-react";
import clsx from "clsx";
import api from "../utils/api";

const THREAT_LEVELS = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

export default function FeedbackWidget({ scanId, aiVerdict }) {
  const [step, setStep]         = useState("idle");   // idle | wrong_detail | submitting | done | error
  const [isCorrect, setIsCorrect] = useState(null);
  const [correctLabel, setCorrectLabel] = useState("");
  const [comment, setComment]   = useState("");
  const [errorMsg, setErrorMsg] = useState("");

  async function submitFeedback(correct, label = null, note = "") {
    setStep("submitting");
    try {
      await api.post("/api/feedback/", {
        scan_id: scanId,
        is_correct: correct,
        correct_label: label || null,
        comment: note || null,
      });
      setStep("done");
    } catch (e) {
      const detail = e.response?.data?.detail || e.message || "Failed to submit";
      setErrorMsg(detail);
      setStep("error");
    }
  }

  function handleThumbsUp() {
    setIsCorrect(true);
    submitFeedback(true);
  }

  function handleThumbsDown() {
    setIsCorrect(false);
    setStep("wrong_detail");
  }

  async function handleWrongSubmit(e) {
    e.preventDefault();
    await submitFeedback(false, correctLabel || null, comment);
  }

  // ── Done state ─────────────────────────────────────────────────────────────
  if (step === "done") return (
    <div className="flex items-center gap-2 text-sm text-green-400">
      <CheckCircle size={16} />
      {isCorrect
        ? "Thanks! Positive feedback recorded."
        : "Thanks! We'll use your correction to improve the model."}
    </div>
  );

  // ── Submitting ─────────────────────────────────────────────────────────────
  if (step === "submitting") return (
    <div className="flex items-center gap-2 text-sm text-gray-500">
      <Loader2 size={14} className="animate-spin" /> Saving feedback…
    </div>
  );

  // ── Error ──────────────────────────────────────────────────────────────────
  if (step === "error") return (
    <p className="text-xs text-red-400">{errorMsg}</p>
  );

  // ── Wrong detail form ──────────────────────────────────────────────────────
  if (step === "wrong_detail") return (
    <form onSubmit={handleWrongSubmit} className="flex flex-col gap-3">
      <p className="text-sm text-gray-300 font-medium">
        What should the correct verdict be?
      </p>
      <div className="flex flex-wrap gap-2">
        {THREAT_LEVELS.map((lvl) => (
          <button
            key={lvl}
            type="button"
            onClick={() => setCorrectLabel(lvl)}
            className={clsx(
              "px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors",
              correctLabel === lvl
                ? "bg-blue-600 border-blue-600 text-white"
                : "border-gray-700 text-gray-400 hover:border-gray-500"
            )}
          >
            {lvl}
          </button>
        ))}
      </div>
      <textarea
        value={comment}
        onChange={(e) => setComment(e.target.value)}
        placeholder="Optional: explain why (e.g. 'this is my company's internal site')"
        rows={2}
        maxLength={500}
        className="w-full bg-gray-950 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-blue-500 resize-none"
      />
      <div className="flex gap-2">
        <button
          type="submit"
          className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-sm rounded-lg font-medium transition-colors"
        >
          Submit correction
        </button>
        <button
          type="button"
          onClick={() => setStep("idle")}
          className="px-4 py-1.5 border border-gray-700 text-gray-400 text-sm rounded-lg hover:border-gray-500 transition-colors"
        >
          Cancel
        </button>
      </div>
    </form>
  );

  // ── Idle — thumbs up/down ──────────────────────────────────────────────────
  return (
    <div className="flex items-center gap-4">
      <span className="text-sm text-gray-500">Was this verdict correct?</span>
      <div className="flex items-center gap-2">
        <button
          onClick={handleThumbsUp}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-gray-700 text-gray-400 hover:border-green-500 hover:text-green-400 transition-colors text-sm"
          title="Yes, the AI got it right"
        >
          <ThumbsUp size={14} /> Yes
        </button>
        <button
          onClick={handleThumbsDown}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-gray-700 text-gray-400 hover:border-red-500 hover:text-red-400 transition-colors text-sm"
          title="No, the AI got it wrong"
        >
          <ThumbsDown size={14} /> No
        </button>
      </div>
    </div>
  );
}
