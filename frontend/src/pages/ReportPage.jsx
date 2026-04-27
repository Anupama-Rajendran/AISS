import { useLocation, useParams, useNavigate } from "react-router-dom";
import { useEffect, useState } from "react";
import { ArrowLeft, ExternalLink } from "lucide-react";
import clsx from "clsx";
import { getScan } from "../utils/api";
import ThreatBadge, { THREAT_CONFIG } from "../components/ThreatBadge";
import ConfidenceMeter from "../components/ConfidenceMeter";
import AgentFlow from "../components/AgentFlow";
import FeedbackWidget from "../components/FeedbackWidget";

function Section({ title, children }) {
  return (
    <div className="bg-gray-900 border border-gray-800 rounded-xl p-4 flex flex-col gap-3">
      <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wider">{title}</h3>
      {children}
    </div>
  );
}

export default function ReportPage() {
  const { scanId } = useParams();
  const location   = useLocation();
  const navigate   = useNavigate();
  const [report, setReport]   = useState(location.state?.report || null);
  const [loading, setLoading] = useState(!report);
  const [error, setError]     = useState(null);

  useEffect(() => {
    if (!report) {
      getScan(scanId)
        .then(setReport)
        .catch(() => setError("Report not found."))
        .finally(() => setLoading(false));
    }
  }, [scanId]);

  if (loading) return (
    <div className="flex items-center justify-center py-24 text-gray-500">
      <div className="flex flex-col items-center gap-3">
        <div className="w-8 h-8 border-2 border-gray-700 border-t-blue-500 rounded-full animate-spin" />
        Loading report…
      </div>
    </div>
  );

  if (error || !report) return (
    <div className="text-red-400 text-center py-20">{error || "Report not found."}</div>
  );

  const cfg = THREAT_CONFIG[report.threat_level] || THREAT_CONFIG.SAFE;

  return (
    <div className="max-w-2xl mx-auto flex flex-col gap-5">

      {/* ── Threat Banner ─────────────────────────────────────────────── */}
      <div className={clsx(
        "rounded-xl border p-5 flex items-start gap-4",
        cfg.bg, cfg.border
      )}>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-3 mb-2 flex-wrap">
            <ThreatBadge level={report.threat_level} size="lg" />
            <span className="text-xs text-gray-500">{report.scam_category}</span>
          </div>
          <p className="text-white font-semibold leading-snug">{report.summary}</p>
          <p className="text-gray-300 text-sm mt-1.5 leading-relaxed">{report.plain_english}</p>
        </div>
      </div>

      {/* ── Confidence meter ──────────────────────────────────────────── */}
      <ConfidenceMeter score={report.confidence_score} level={report.threat_level} />

      {/* ── Recommended action ────────────────────────────────────────── */}
      <Section title="Recommended Action">
        <p className="text-white text-sm leading-relaxed">{report.recommended_action}</p>
      </Section>

      {/* ── Red flags ─────────────────────────────────────────────────── */}
      {report.red_flags?.length > 0 && (
        <Section title={`Red Flags (${report.red_flags.length})`}>
          <ul className="flex flex-col gap-2">
            {report.red_flags.map((flag, i) => (
              <li key={i} className="flex items-start gap-2 text-sm text-gray-300">
                <span className="text-red-400 shrink-0 mt-0.5">•</span>
                {flag}
              </li>
            ))}
          </ul>
        </Section>
      )}

      {/* ── Verified sources ──────────────────────────────────────────── */}
      {report.verified_sources?.length > 0 && (
        <Section title="Verified Sources (RAG)">
          <ul className="flex flex-col gap-1.5">
            {report.verified_sources.map((src, i) => (
              <li key={i} className="flex items-center gap-2 text-sm text-blue-400">
                <ExternalLink size={12} className="shrink-0" />
                {src}
              </li>
            ))}
          </ul>
        </Section>
      )}

      {/* ── Agent reasoning chain ─────────────────────────────────────── */}
      <AgentFlow
        reasoning={report.agent_reasoning}
        skepticPass={report.skeptic_pass_applied}
      />

      {/* ── Human-in-the-loop Feedback ───────────────────────────────── */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-4">
        <p className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-3">
          Help Improve AISS
        </p>
        <FeedbackWidget scanId={report.scan_id} aiVerdict={report.threat_level} />
      </div>

      {/* ── Meta ──────────────────────────────────────────────────────── */}
      <div className="flex items-center justify-between text-xs text-gray-600">
        <span>Scan ID: {report.scan_id}</span>
        <span>{new Date(report.scan_timestamp).toLocaleString()}</span>
      </div>

      <button
        onClick={() => navigate("/scan")}
        className="flex items-center gap-1.5 text-sm text-gray-500 hover:text-gray-300 transition-colors self-start"
      >
        <ArrowLeft size={14} /> Run another scan
      </button>
    </div>
  );
}
