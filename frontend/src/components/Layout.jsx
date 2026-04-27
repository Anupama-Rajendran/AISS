import { Outlet, NavLink, useNavigate } from "react-router-dom";
import { ShieldCheck, History, Search, Home, LogOut, User } from "lucide-react";
import clsx from "clsx";
import { useAuth } from "../context/AuthContext";

const navItems = [
  { to: "/",       label: "Home",    icon: Home,    end: true },
  { to: "/scan",   label: "Scan",    icon: Search },
  { to: "/history",label: "History", icon: History },
];

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  function handleLogout() {
    logout();
    navigate("/");
  }

  return (
    <div className="min-h-screen flex flex-col">
      {/* Header */}
      <header className="border-b border-gray-800 bg-gray-900/80 backdrop-blur sticky top-0 z-50">
        <div className="max-w-5xl mx-auto px-4 h-16 flex items-center justify-between gap-4">
          <NavLink to="/" className="flex items-center gap-2 font-bold text-lg text-white shrink-0">
            <ShieldCheck className="text-blue-500" size={24} />
            AI Scam Shield
          </NavLink>

          <nav className="flex items-center gap-1">
            {navItems.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) =>
                  clsx(
                    "flex items-center gap-1.5 px-3 py-2 rounded-md text-sm font-medium transition-colors",
                    isActive
                      ? "bg-blue-600 text-white"
                      : "text-gray-400 hover:text-white hover:bg-gray-800"
                  )
                }
              >
                <Icon size={16} />
                {label}
              </NavLink>
            ))}
          </nav>

          {/* Auth controls */}
          <div className="flex items-center gap-2 shrink-0">
            {user ? (
              <>
                <div className="hidden sm:flex items-center gap-1.5 text-xs text-gray-400 bg-gray-800 px-3 py-1.5 rounded-lg">
                  <User size={12} />
                  <span className="truncate max-w-[120px]">{user.email}</span>
                  <span className="text-gray-600">·</span>
                  <span className="text-blue-400">{user.scans_today}/{user.plan === "paid" ? "∞" : "20"}</span>
                </div>
                <button
                  onClick={handleLogout}
                  className="flex items-center gap-1.5 text-sm text-gray-400 hover:text-white hover:bg-gray-800 px-3 py-2 rounded-md transition-colors"
                >
                  <LogOut size={15} />
                  <span className="hidden sm:inline">Sign out</span>
                </button>
              </>
            ) : (
              <>
                <NavLink
                  to="/login"
                  className="text-sm text-gray-400 hover:text-white px-3 py-2 rounded-md transition-colors"
                >
                  Sign in
                </NavLink>
                <NavLink
                  to="/register"
                  className="text-sm bg-blue-600 hover:bg-blue-500 text-white px-3 py-2 rounded-md transition-colors"
                >
                  Register
                </NavLink>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-5xl mx-auto w-full px-4 py-8">
        <Outlet />
      </main>

      <footer className="border-t border-gray-800 text-center text-xs text-gray-600 py-4">
        AI Scam Shield — Capstone 2026
      </footer>
    </div>
  );
}
