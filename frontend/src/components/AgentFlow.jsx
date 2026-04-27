import { useState } from "react";
import { ChevronDown, ChevronUp, Cpu, Database, FileText, Zap } from "lucide-react";
import clsx from "clsx";

const STEPS = [
  {
    key: "analyzer",
    label: "Analyzer Agent",
    icon: Cpu,
    color: "text-blue-400",
    bg: "bg-blue-400/10",
    border: "border-blue-400/20",
    description: "Extracts features, red flags and forms initial hypothesis",
  },
  {
    key: "rag_verification",
    label: "RAG Verification",
    icon: Database,
    color: "text-violet-400",
    bg: "bg-violet-400/10",
    border: "border-violet-400/20",
    description: "Cross-references against PhishTank, URLhaus, UCI datasets",
  },
  {
    key: "explainer",
    label: "Explainer Agent",
    icon: FileText,
    color: "text-emerald-400",
    bg: "bg-emerald-400/10",
    border: "border-emerald-400/20",
    description: "Synthesises evidence into final confidence score and report",
  },
];

export default function AgentFlow({ reasoning, skepticPass }) {
  const [open, setOpen] = useState(false);

  // Detect if pipeline was skipped (pre-screener fast path)
  const wasPreScreened =
    reasoning?.analyzer?.startsWith("PreScreener:") ?? false;

  return (
    <div className="rounded-xl border border-gray-800 overflow-hidden">
      <button
        onClick={() => setOpen((o) => !o)}
        className="w-full flex items-center justify-between px-4 py-3 hover:bg-gray-800/40 transition-colors"
      >
        <div className="flex items-center gap-2 text-sm font-medium text-gray-300">
          <Zap size={15} className="text-yellow-400" />
          Agent Reasoning Chain
          {wasPreScreened && (
            <span className="text-xs bg-yellow-400/10 text-yellow-400 border border-yellow-400/20 px-2 py-0.5 rounded-full">
              Fast path
            </span>
          )}
        </div>
        {open ? <ChevronUp size={15} className="text-gray-500" /> : <ChevronDown size={15} className="text-gray-500" />}
      </button>

      {open && (
        <div className="px-4 pb-5 pt-1 flex flex-col gap-0">
          {STEPS.map((step, i) => {
            const Icon = step.icon;
            const text = reasoning?.[step.key] || "—";
            const isLast = i === STEPS.length - 1;

            return (
              <div key={step.key} className="flex gap-3">
                {/* Timeline spine */}
                <div className="flex flex-col items-center pt-1">
                  <div className={clsx(
                    "w-7 h-7 rounded-full border flex items-center justify-center shrink-0",
                    step.bg, step.border
                  )}>
                    <Icon size={13} className={step.color} />
                  </div>
                  {!isLast && <div className="w-px flex-1 bg-gray-800 my-1" />}
                </div>

                {/* Content */}
                <div className={clsx("pb-4", isLast && "pb-0")}>
                  <p className="text-xs font-semibold text-gray-400 mb-0.5">{step.label}</p>
                  <p className="text-xs text-gray-500 italic mb-1">{step.description}</p>
                  <p className="text-sm text-gray-200 leading-relaxed">{text}</p>
                </div>
              </div>
            );
          })}

          {skepticPass && (
            <div className="mt-3 flex items-start gap-2 bg-amber-400/5 border border-amber-400/20 rounded-lg px-3 py-2">
              <span className="text-amber-400 text-xs mt-0.5">⚠</span>
              <p className="text-xs text-amber-300/80">
                <strong>Skeptic Pass applied</strong> — Confidence lowered because the Analyzer
                flagged suspicious signals but RAG found no corroborating database evidence.
                This prevents false positives.
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
