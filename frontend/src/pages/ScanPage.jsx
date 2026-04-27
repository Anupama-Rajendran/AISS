import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Link2, Mail, MessageSquare, Loader2, Zap } from "lucide-react";
import clsx from "clsx";
import { scanContent } from "../utils/api";
import { usePreScreenerStatus } from "../hooks/useApi";

const INPUT_TYPES = [
  { value: "url",   label: "URL",   icon: Link2,         placeholder: "https://example.com/login" },
  { value: "email", label: "Email", icon: Mail,          placeholder: "Paste the full email body here…" },
  { value: "sms",   label: "SMS",   icon: MessageSquare, placeholder: "Paste the SMS message here…" },
];

const LOADING_STEPS = [
  { after: 0,    text: "Running pre-screener…" },
  { after: 3000, text: "Analyzer Agent extracting features…" },
  { after: 8000, text: "RAG cross-referencing threat databases…" },
  { after: 16000, text: "Explainer Agent building your report…" },
  { after: 28000, text: "Almost there — Claude is finishing up…" },
];

export default function ScanPage() {
  const [inputType, setInputType]     = useState("url");
  const [content, setContent]         = useState("");
  const [loading, setLoading]         = useState(false);
  const [loadingStep, setLoadingStep] = useState(0);
  const [error, setError]             = useState(null);
  const navigate = useNavigate();
  const prescreener = usePreScreenerStatus();

  const selectedType = INPUT_TYPES.find((t) => t.value === inputType);

  async function handleScan(e) {
    e.preventDefault();
    if (!content.trim()) return;
    setLoading(true);
    setLoadingStep(0);
    setError(null);

    // Advance step labels as time passes
    const timers = LOADING_STEPS.slice(1).map(({ after }, idx) =>
      setTimeout(() => setLoadingStep(idx + 1), after)
    );

    try {
      const report = await scanContent({ content: content.trim(), input_type: inputType });
      navigate(`/report/${report.scan_id}`, { state: { report } });
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || "";
      if (msg.toLowerCase().includes("timeout") || err.code === "ECONNABORTED") {
        setError("Analysis is taking longer than expected. The backend may be warming up — please try again in a few seconds.");
      } else {
        setError(msg || "Scan failed. Is the backend running?");
      }
    } finally {
      timers.forEach(clearTimeout);
      setLoading(false);
      setLoadingStep(0);
    }
  }

  return (
    <div className="max-w-2xl mx-auto flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Analyze Content</h1>
        <p className="text-gray-400 text-sm mt-1">
          Paste a URL, email body, or SMS message to run a full AI threat analysis.
        </p>
      </div>

      {/* PreScreener status pill */}
      {prescreener?.ready && (
        <div className="flex items-center gap-2 text-xs text-yellow-400 bg-yellow-400/5 border border-yellow-400/20 rounded-lg px-3 py-2 self-start">
          <Zap size={12} />
          <span>
            <strong>Fast pre-screener active</strong> — clearly safe inputs skip Claude and return in &lt;50ms
          </span>
        </div>
      )}

      <form onSubmit={handleScan} className="flex flex-col gap-4">
        {/* Type selector */}
        <div className="flex gap-2">
          {INPUT_TYPES.map(({ value, label, icon: Icon }) => (
            <button
              key={value}
              type="button"
              onClick={() => { setInputType(value); setContent(""); }}
              className={clsx(
                "flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-medium border transition-colors",
                inputType === value
                  ? "bg-blue-600 border-blue-600 text-white"
                  : "border-gray-700 text-gray-400 hover:border-gray-500 hover:text-white"
              )}
            >
              <Icon size={14} /> {label}
            </button>
          ))}
        </div>

        {/* Input */}
        <textarea
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder={selectedType.placeholder}
          rows={inputType === "url" ? 2 : 6}
          className="w-full bg-gray-900 border border-gray-700 rounded-lg px-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500 resize-none transition-colors"
        />

        {error && <p className="text-red-400 text-sm">{error}</p>}

        <button
          type="submit"
          disabled={loading || !content.trim()}
          className="flex items-center justify-center gap-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold py-3 rounded-lg transition-colors"
        >
          {loading ? (
            <span className="flex flex-col items-center gap-0.5">
              <span className="flex items-center gap-2">
                <Loader2 size={18} className="animate-spin" />
                {LOADING_STEPS[loadingStep].text}
              </span>
              <span className="text-xs font-normal opacity-60">This takes 15–45 seconds</span>
            </span>
          ) : (
            "Analyze Now"
          )}
        </button>
      </form>

      {/* How it works */}
      <div className="bg-gray-900/50 border border-gray-800 rounded-xl p-4">
        <p className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-3">How it works</p>
        <div className="flex flex-col gap-2">
          {[
            { step: "1", label: "PreScreener", desc: "Fast local classifier (<50ms) filters clearly safe content" },
            { step: "2", label: "Analyzer Agent", desc: "Extracts features, red flags, and forms a hypothesis" },
            { step: "3", label: "RAG Verification", desc: "Cross-references PhishTank, URLhaus, UCI datasets" },
            { step: "4", label: "Explainer Agent", desc: "Synthesises evidence into your plain-English report" },
          ].map(({ step, label, desc }) => (
            <div key={step} className="flex items-start gap-3">
              <span className="w-5 h-5 rounded-full bg-blue-600/20 border border-blue-600/30 text-blue-400 text-xs flex items-center justify-center shrink-0 mt-0.5 font-bold">
                {step}
              </span>
              <div>
                <span className="text-sm text-white font-medium">{label}</span>
                <span className="text-xs text-gray-500 ml-2">{desc}</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
