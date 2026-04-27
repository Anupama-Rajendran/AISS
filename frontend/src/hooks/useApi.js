import { useState, useEffect } from "react";
import axios from "axios";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || "",
  timeout: 30000,
});

export function usePreScreenerStatus() {
  const [status, setStatus] = useState(null);

  useEffect(() => {
    api.get("/api/rag/prescreener")
      .then((r) => setStatus(r.data))
      .catch(() => setStatus(null));
  }, []);

  return status;
}

export function useRAGStats() {
  const [stats, setStats] = useState(null);

  useEffect(() => {
    api.get("/api/rag/stats")
      .then((r) => setStats(r.data))
      .catch(() => setStats(null));
  }, []);

  return stats;
}
