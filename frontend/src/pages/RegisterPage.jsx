import { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { ShieldCheck, Loader2 } from "lucide-react";
import { register, login, getMe } from "../utils/api";
import { useAuth } from "../context/AuthContext";

export default function RegisterPage() {
  const [form, setForm]       = useState({ email: "", password: "", full_name: "" });
  const [error, setError]     = useState(null);
  const [loading, setLoading] = useState(false);
  const { login: setUser }    = useAuth();
  const navigate              = useNavigate();

  const update = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));

  async function handleSubmit(e) {
    e.preventDefault();
    if (form.password.length < 8) {
      setError("Password must be at least 8 characters");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      await register(form);
      await login({ email: form.email, password: form.password });
      const me = await getMe();
      setUser(me);
      navigate("/", { replace: true });
    } catch (err) {
      setError(err.response?.data?.detail || "Registration failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="max-w-sm mx-auto pt-16 flex flex-col gap-6">
      <div className="flex flex-col items-center gap-2">
        <ShieldCheck className="text-blue-500" size={36} />
        <h1 className="text-2xl font-bold text-white">Create account</h1>
        <p className="text-gray-500 text-sm">Free plan — 20 scans/day</p>
      </div>

      <form onSubmit={handleSubmit} className="flex flex-col gap-4 bg-gray-900 border border-gray-800 rounded-xl p-6">
        <div className="flex flex-col gap-1.5">
          <label className="text-xs font-medium text-gray-400">Full name (optional)</label>
          <input
            type="text" value={form.full_name} onChange={update("full_name")}
            className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2.5 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
            placeholder="Jane Smith"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <label className="text-xs font-medium text-gray-400">Email</label>
          <input
            type="email" required value={form.email} onChange={update("email")}
            className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2.5 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
            placeholder="you@example.com"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <label className="text-xs font-medium text-gray-400">Password</label>
          <input
            type="password" required value={form.password} onChange={update("password")}
            className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2.5 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
            placeholder="Min 8 characters"
          />
        </div>

        {error && <p className="text-red-400 text-sm">{error}</p>}

        <button
          type="submit" disabled={loading}
          className="flex items-center justify-center gap-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-semibold py-2.5 rounded-lg transition-colors"
        >
          {loading ? <><Loader2 size={16} className="animate-spin" /> Creating…</> : "Create account"}
        </button>
      </form>

      <p className="text-center text-sm text-gray-500">
        Already have an account?{" "}
        <Link to="/login" className="text-blue-400 hover:text-blue-300">Sign in →</Link>
      </p>
    </div>
  );
}
