import { useState } from "react";
import { Lock, LogIn, UserPlus } from "lucide-react";

interface AuthPanelProps {
  onAuthSuccess: (email: string, password: string, mode: "login" | "register") => Promise<void>;
  loading: boolean;
  error: string | null;
}

export function AuthPanel({ onAuthSuccess, loading, error }: AuthPanelProps) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onAuthSuccess(email.trim(), password, mode);
  };

  return (
    <section className="panel auth-panel">
      <div className="panel-header">
        <h2 className="history-title">
          <Lock size={18} />
          <span>{mode === "login" ? "Sign In to AI Scam Shield" : "Create Account"}</span>
        </h2>
      </div>

      <div className="mode-tabs" role="tablist">
        <button
          type="button"
          className={`mode-tab ${mode === "login" ? "active" : ""}`}
          onClick={() => setMode("login")}
          disabled={loading}
        >
          <LogIn size={15} />
          <span>Login</span>
        </button>
        <button
          type="button"
          className={`mode-tab ${mode === "register" ? "active" : ""}`}
          onClick={() => setMode("register")}
          disabled={loading}
        >
          <UserPlus size={15} />
          <span>Register</span>
        </button>
      </div>

      {error && (
        <div className="error-banner" role="alert" style={{ marginBottom: "0.9rem" }}>
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} className="auth-form">
        <label className="field-label">
          <span>Email</span>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            disabled={loading}
          />
        </label>

        <label className="field-label">
          <span>Password (min 8 characters)</span>
          <input
            type="password"
            required
            minLength={8}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••"
            disabled={loading}
          />
        </label>

        <button type="submit" className="primary-btn" disabled={loading || !email.trim() || password.length < 8}>
          <span>{loading ? "Please wait..." : mode === "login" ? "Sign In" : "Create Account"}</span>
        </button>
      </form>
    </section>
  );
}
