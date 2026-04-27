import { useNavigate } from "react-router-dom";
import { ShieldCheck, Zap, BookOpen, ArrowRight } from "lucide-react";

const features = [
  {
    icon: Zap,
    title: "3-Agent AI Pipeline",
    desc: "Analyzer → RAG Verifier → Explainer work in sequence to deliver grounded, evidence-backed verdicts.",
  },
  {
    icon: ShieldCheck,
    title: "Zero-Day Scam Detection",
    desc: "Not just blocklists — AI reasoning detects brand-new scam patterns never seen before.",
  },
  {
    icon: BookOpen,
    title: "Plain-English Reports",
    desc: "Every scan explains exactly why something is dangerous and what you should do next.",
  },
];

export default function HomePage() {
  const navigate = useNavigate();

  return (
    <div className="flex flex-col items-center gap-12 py-12 text-center">
      {/* Hero */}
      <div className="flex flex-col items-center gap-4 max-w-2xl">
        <div className="p-4 bg-blue-600/20 rounded-full">
          <ShieldCheck className="text-blue-400" size={48} />
        </div>
        <h1 className="text-4xl font-bold text-white">
          AI-Powered Scam Detection
        </h1>
        <p className="text-gray-400 text-lg">
          Paste any URL, email, or SMS message. Get an instant AI threat report
          with confidence score, red flags, and a plain-English explanation.
        </p>
        <button
          onClick={() => navigate("/scan")}
          className="flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white font-semibold px-6 py-3 rounded-lg transition-colors mt-2"
        >
          Start Scanning <ArrowRight size={18} />
        </button>
      </div>

      {/* Features */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 w-full">
        {features.map(({ icon: Icon, title, desc }) => (
          <div
            key={title}
            className="bg-gray-900 border border-gray-800 rounded-xl p-6 text-left flex flex-col gap-3"
          >
            <div className="p-2 bg-blue-600/10 rounded-lg w-fit">
              <Icon className="text-blue-400" size={20} />
            </div>
            <h3 className="font-semibold text-white">{title}</h3>
            <p className="text-gray-400 text-sm">{desc}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
