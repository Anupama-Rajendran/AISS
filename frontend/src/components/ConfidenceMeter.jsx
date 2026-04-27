import clsx from "clsx";

// Explicit colour map — no dynamic string replacement so Tailwind never purges these
const LEVEL_STYLES = {
  SAFE:     { bar: "#4ade80", label: "text-green-400",  dot: "bg-green-400",  tag: "Safe" },
  LOW:      { bar: "#a3e635", label: "text-lime-400",   dot: "bg-lime-400",   tag: "Low Risk" },
  MEDIUM:   { bar: "#fbbf24", label: "text-amber-400",  dot: "bg-amber-400",  tag: "Medium Risk" },
  HIGH:     { bar: "#f87171", label: "text-red-400",    dot: "bg-red-400",    tag: "High Risk" },
  CRITICAL: { bar: "#c084fc", label: "text-purple-400", dot: "bg-purple-400", tag: "Critical" },
};

// Plain-English descriptors shown below the score number
const SCORE_LABEL = (score) => {
  if (score <= 20)  return "Very likely safe";
  if (score <= 40)  return "Probably safe";
  if (score <= 60)  return "Uncertain — review carefully";
  if (score <= 80)  return "Likely a scam";
  return "Almost certainly a scam";
};

export default function ConfidenceMeter({ score, level }) {
  const cfg = LEVEL_STYLES[level] || LEVEL_STYLES.SAFE;
  const pct = Math.max(0, Math.min(100, score));

  return (
    <div className="flex flex-col gap-3 p-4 rounded-xl bg-gray-900 border border-gray-800">

      {/* Score number + descriptor */}
      <div className="flex items-end justify-between">
        <div>
          <p className="text-gray-300 text-sm font-medium mb-0.5">Confidence Score</p>
          <p className={clsx("text-xs font-medium", cfg.label)}>{SCORE_LABEL(score)}</p>
        </div>
        <div className="text-right">
          <span className={clsx("font-extrabold text-4xl tabular-nums leading-none", cfg.label)}>
            {score}
          </span>
          <span className="text-gray-500 text-lg font-normal">/100</span>
        </div>
      </div>

      {/* Bar track */}
      <div className="relative h-5 bg-gray-800 rounded-full overflow-hidden border border-gray-700">
        {/* Filled portion */}
        <div
          className="h-full rounded-full transition-all duration-700"
          style={{ width: `${pct}%`, backgroundColor: cfg.bar }}
        />
        {/* Subtle gradient overlay for depth */}
        <div
          className="absolute inset-0 rounded-full"
          style={{
            background: "linear-gradient(to bottom, rgba(255,255,255,0.08) 0%, transparent 60%)",
            pointerEvents: "none",
          }}
        />
      </div>

      {/* Safe ←→ Likely Scam labels */}
      <div className="flex justify-between items-center">
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-green-400 inline-block" />
          <span className="text-green-400 text-sm font-semibold">Safe</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="text-red-400 text-sm font-semibold">Likely Scam</span>
          <span className="w-2.5 h-2.5 rounded-full bg-red-400 inline-block" />
        </div>
      </div>
    </div>
  );
}
