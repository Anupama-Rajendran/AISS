import { useEffect, useState, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import { Clock, ChevronRight, Trash2, Loader2 } from "lucide-react";
import ThreatBadge from "../components/ThreatBadge";
import { getHistory, deleteScan } from "../utils/api";

export default function HistoryPage() {
  const [scans, setScans]       = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState(null);
  const [page, setPage]         = useState(1);
  const [totalPages, setTotal]  = useState(1);
  const [deleting, setDeleting] = useState(null);
  const navigate = useNavigate();

  const fetchHistory = useCallback(async (p = 1) => {
    setLoading(true);
    setError(null);
    try {
      const data = await getHistory(p, 20);
      setScans(data.scans);
      setTotal(data.pages);
      setPage(p);
    } catch {
      setError("Failed to load history.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { fetchHistory(1); }, [fetchHistory]);

  async function handleDelete(e, scanId) {
    e.stopPropagation();
    setDeleting(scanId);
    try {
      await deleteScan(scanId);
      setScans((prev) => prev.filter((s) => s.scan_id !== scanId));
    } catch {
      /* silently ignore */
    } finally {
      setDeleting(null);
    }
  }

  if (loading) return (
    <div className="flex items-center justify-center py-24">
      <Loader2 size={28} className="animate-spin text-blue-500" />
    </div>
  );

  if (error) return (
    <div className="flex flex-col items-center gap-3 py-20 text-red-400">
      <p>{error}</p>
      <button onClick={() => fetchHistory(1)} className="text-sm text-blue-400 hover:underline">Retry</button>
    </div>
  );

  if (scans.length === 0) return (
    <div className="flex flex-col items-center gap-4 py-20 text-gray-500">
      <Clock size={40} />
      <p>No scan history yet. Run your first scan to see results here.</p>
    </div>
  );

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-white">Scan History</h1>
        <span className="text-xs text-gray-500">{scans.length} result{scans.length !== 1 ? "s" : ""}</span>
      </div>

      <div className="flex flex-col gap-2">
        {scans.map((item) => (
          <button
            key={item.scan_id}
            onClick={() => navigate(`/report/${item.scan_id}`)}
            className="flex items-center justify-between bg-gray-900 border border-gray-800 rounded-xl px-4 py-3 hover:border-gray-600 transition-colors text-left gap-3"
          >
            <div className="flex flex-col gap-0.5 min-w-0">
              <span className="text-sm text-white font-medium truncate">
                {item.content_preview}
              </span>
              <span className="text-xs text-gray-500">
                {new Date(item.scan_timestamp).toLocaleString()} · {item.input_type?.toUpperCase()}
              </span>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <ThreatBadge level={item.threat_level} size="sm" />
              <button
                onClick={(e) => handleDelete(e, item.scan_id)}
                disabled={deleting === item.scan_id}
                className="text-gray-600 hover:text-red-400 transition-colors p-1 rounded"
                title="Delete"
              >
                {deleting === item.scan_id
                  ? <Loader2 size={14} className="animate-spin" />
                  : <Trash2 size={14} />}
              </button>
              <ChevronRight size={16} className="text-gray-600" />
            </div>
          </button>
        ))}
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-center gap-3 pt-2">
          <button
            disabled={page <= 1}
            onClick={() => fetchHistory(page - 1)}
            className="text-sm text-gray-400 hover:text-white disabled:opacity-30 px-3 py-1.5 rounded-md hover:bg-gray-800 transition-colors"
          >
            ← Prev
          </button>
          <span className="text-xs text-gray-500">Page {page} of {totalPages}</span>
          <button
            disabled={page >= totalPages}
            onClick={() => fetchHistory(page + 1)}
            className="text-sm text-gray-400 hover:text-white disabled:opacity-30 px-3 py-1.5 rounded-md hover:bg-gray-800 transition-colors"
          >
            Next →
          </button>
        </div>
      )}
    </div>
  );
}
