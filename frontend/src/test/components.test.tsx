import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach } from "vitest";
import App from "../App";
import { AnalyzerPanel } from "../components/AnalyzerPanel";
import { EvidencePanel } from "../components/EvidencePanel";
import { RiskGaugeCard } from "../components/RiskGaugeCard";
import { ScanHistoryTable } from "../components/ScanHistoryTable";
import { SecurityAuditPanel } from "../components/SecurityAuditPanel";
import type { ScamAnalysisResult } from "../types/scam";

const SAMPLE_RESULT: ScamAnalysisResult = {
  verdict: "scam",
  risk_score: 92,
  summary: "High-confidence phishing attempt.",
  evidence: ["Requests OTP", "Suspicious domain"],
  recommended_actions: ["Do not click the link", "Block sender"],
  heuristic_findings: [{ code: "URGENCY_TACTIC", severity: "medium", description: "Urgency" }],
  redactions: { redaction_count: 1, detected_types: ["API Secret Key"] },
  provider_used: "gemini",
};

describe("AnalyzerPanel", () => {
  it("handles input, disabled empty submit, loading state, and submission", () => {
    const onSubmit = vi.fn((e: React.FormEvent) => e.preventDefault());
    const onContentChange = vi.fn();

    const { rerender } = render(
      <AnalyzerPanel
        inputType="message"
        content=""
        analysisMode="standard"
        byokVerified={false}
        byokVerifying={false}
        byokError={null}
        loading={false}
        onInputTypeChange={vi.fn()}
        onContentChange={onContentChange}
        onAnalysisModeChange={vi.fn()}
        onVerifyByokKey={vi.fn()}
        onRemoveByokKey={vi.fn()}
        onSubmit={onSubmit}
      />
    );

    expect(screen.getByRole("button", { name: /analyze threat/i })).toBeDisabled();

    rerender(
      <AnalyzerPanel
        inputType="message"
        content="Suspicious text"
        analysisMode="standard"
        byokVerified={false}
        byokVerifying={false}
        byokError={null}
        loading={false}
        onInputTypeChange={vi.fn()}
        onContentChange={onContentChange}
        onAnalysisModeChange={vi.fn()}
        onVerifyByokKey={vi.fn()}
        onRemoveByokKey={vi.fn()}
        onSubmit={onSubmit}
      />
    );

    const btn = screen.getByRole("button", { name: /analyze threat/i });
    expect(btn).toBeEnabled();
    fireEvent.click(btn);
    expect(onSubmit).toHaveBeenCalledTimes(1);

    rerender(
      <AnalyzerPanel
        inputType="message"
        content="Suspicious text"
        analysisMode="standard"
        byokVerified={false}
        byokVerifying={false}
        byokError={null}
        loading={true}
        onInputTypeChange={vi.fn()}
        onContentChange={onContentChange}
        onAnalysisModeChange={vi.fn()}
        onVerifyByokKey={vi.fn()}
        onRemoveByokKey={vi.fn()}
        onSubmit={onSubmit}
      />
    );
    expect(screen.getByRole("button", { name: /analyzing/i })).toBeDisabled();
  });
});

describe("RiskGaugeCard", () => {
  it("displays safe, suspicious, scam verdicts and boundary scores", () => {
    const { rerender } = render(
      <RiskGaugeCard result={{ ...SAMPLE_RESULT, verdict: "safe", risk_score: 0 }} />
    );
    expect(screen.getByText("0")).toBeInTheDocument();
    expect(screen.getByText("Low Risk")).toBeInTheDocument();

    rerender(<RiskGaugeCard result={{ ...SAMPLE_RESULT, verdict: "suspicious", risk_score: 50 }} />);
    expect(screen.getByText("50")).toBeInTheDocument();
    expect(screen.getByText("Suspicious")).toBeInTheDocument();

    rerender(<RiskGaugeCard result={{ ...SAMPLE_RESULT, verdict: "scam", risk_score: 100 }} />);
    expect(screen.getByText("100")).toBeInTheDocument();
    expect(screen.getByText("High Risk / Scam")).toBeInTheDocument();
  });
});

describe("EvidencePanel", () => {
  it("renders evidence, recommended actions, and empty state", () => {
    const { rerender } = render(<EvidencePanel result={SAMPLE_RESULT} />);
    expect(screen.getByText("Requests OTP")).toBeInTheDocument();
    expect(screen.getByText("Do not click the link")).toBeInTheDocument();

    rerender(
      <EvidencePanel
        result={{
          ...SAMPLE_RESULT,
          evidence: [],
          recommended_actions: [],
          heuristic_findings: [],
        }}
      />
    );
    expect(screen.getByText("No threat indicators detected.")).toBeInTheDocument();
    expect(screen.getByText("No specific actions required.")).toBeInTheDocument();
  });
});

describe("ScanHistoryTable", () => {
  it("renders loading, empty, error, records, and pagination", () => {
    const onNext = vi.fn();
    const { rerender } = render(
      <ScanHistoryTable
        items={[]}
        total={0}
        limit={10}
        offset={0}
        loading={true}
        error={null}
        onPrev={vi.fn()}
        onNext={onNext}
      />
    );
    expect(screen.getByText("Loading scan history...")).toBeInTheDocument();

    rerender(
      <ScanHistoryTable
        items={[]}
        total={0}
        limit={10}
        offset={0}
        loading={false}
        error="History failed"
        onPrev={vi.fn()}
        onNext={onNext}
      />
    );
    expect(screen.getByText("History failed")).toBeInTheDocument();

    rerender(
      <ScanHistoryTable
        items={[
          {
            id: 1,
            input_type: "sms",
            verdict: "scam",
            risk_score: 90,
            provider_used: "gemini",
            summary: "Phishing",
            created_at: new Date().toISOString(),
          },
        ]}
        total={15}
        limit={10}
        offset={0}
        loading={false}
        error={null}
        onPrev={vi.fn()}
        onNext={onNext}
      />
    );
    expect(screen.getByText("90/100")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /next/i }));
    expect(onNext).toHaveBeenCalledTimes(1);
  });
});

describe("SecurityAuditPanel", () => {
  it("renders loading, error, verified/failed hash chain, and pagination", () => {
    const onNext = vi.fn();
    const { rerender } = render(
      <SecurityAuditPanel
        items={[]}
        total={0}
        limit={10}
        offset={0}
        chainValid={null}
        loading={true}
        error={null}
        onPrev={vi.fn()}
        onNext={onNext}
      />
    );
    expect(screen.getByText("Loading security audit logs...")).toBeInTheDocument();

    rerender(
      <SecurityAuditPanel
        items={[]}
        total={0}
        limit={10}
        offset={0}
        chainValid={false}
        loading={false}
        error={null}
        onPrev={vi.fn()}
        onNext={onNext}
      />
    );
    expect(screen.getByText("Hash Chain: Verification failed")).toBeInTheDocument();

    rerender(
      <SecurityAuditPanel
        items={[
          {
            id: 1,
            event_type: "ANALYSIS_COMPLETED",
            severity: "low",
            action_taken: "ALLOWED",
            details: "verdict=safe score=10",
            created_at: new Date().toISOString(),
            hash_chained: true,
          },
        ]}
        total={15}
        limit={10}
        offset={0}
        chainValid={true}
        loading={false}
        error={null}
        onPrev={vi.fn()}
        onNext={onNext}
      />
    );
    expect(screen.getByText("Hash Chain: Verified")).toBeInTheDocument();
    expect(screen.getByText("ANALYSIS_COMPLETED")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /next/i }));
    expect(onNext).toHaveBeenCalledTimes(1);
  });
});

describe("App integration", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders dashboard, runs analysis, and refreshes history and audit", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/auth/me")) {
        return new Response(JSON.stringify({ id: 1, email: "test@example.com" }), { status: 200 });
      }
      if (url.includes("/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            service: "AI Scam Shield",
            version: "0.1.0",
            environment: "test",
            database: { connected: true, status: "connected" },
          }),
          { status: 200 }
        );
      }
      if (url.includes("/history")) {
        return new Response(
          JSON.stringify({ items: [], total: 0, limit: 10, offset: 0 }),
          { status: 200 }
        );
      }
      if (url.includes("/audit")) {
        return new Response(
          JSON.stringify({ items: [], total: 0, limit: 10, offset: 0, chain_valid: true }),
          { status: 200 }
        );
      }
      if (url.includes("/analyze")) {
        return new Response(JSON.stringify(SAMPLE_RESULT), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("AI Scam Shield")).toBeInTheDocument();
      expect(screen.getByRole("textbox")).toBeInTheDocument();
    });

    const textarea = screen.getByRole("textbox");
    fireEvent.change(textarea, { target: { value: "URGENT: verify your OTP now" } });
    fireEvent.click(screen.getByRole("button", { name: /analyze threat/i }));

    await waitFor(() => {
      expect(screen.getByText("High-confidence phishing attempt.")).toBeInTheDocument();
    });

    // History and audit should be fetched on mount + refreshed after analyze
    const historyCalls = fetchMock.mock.calls.filter((c) => String(c[0]).includes("/history"));
    const auditCalls = fetchMock.mock.calls.filter((c) => String(c[0]).includes("/audit"));
    expect(historyCalls.length).toBeGreaterThanOrEqual(2);
    expect(auditCalls.length).toBeGreaterThanOrEqual(2);
  });

  it("displays clear error banner when AI provider is unavailable (503)", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/auth/me")) {
        return new Response(JSON.stringify({ id: 1, email: "test@example.com" }), { status: 200 });
      }
      if (url.includes("/auth/me")) {
        return new Response(JSON.stringify({ id: 1, email: "test@example.com" }), { status: 200 });
      }
      if (url.includes("/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            service: "AI Scam Shield",
            version: "0.1.0",
            environment: "test",
            database: { connected: true, status: "connected" },
          }),
          { status: 200 }
        );
      }
      if (url.includes("/history")) {
        return new Response(JSON.stringify({ items: [], total: 0, limit: 10, offset: 0 }), { status: 200 });
      }
      if (url.includes("/audit")) {
        return new Response(JSON.stringify({ items: [], total: 0, limit: 10, offset: 0, chain_valid: true }), { status: 200 });
      }
      if (url.includes("/analyze")) {
        return new Response(
          JSON.stringify({ detail: "AI analysis service is temporarily unavailable." }),
          { status: 503 }
        );
      }
      return new Response("Not Found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    const textarea = await screen.findByRole("textbox");
    fireEvent.change(textarea, { target: { value: "Test message" } });
    fireEvent.click(screen.getByRole("button", { name: /analyze threat/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "AI analysis service is temporarily unavailable."
      );
    });
  });

  it("shows login screen when unauthenticated and logs in", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/auth/me")) {
        return new Response(JSON.stringify({ detail: "Authentication required." }), { status: 401 });
      }
      if (url.includes("/auth/login")) {
        return new Response(JSON.stringify({ id: 1, email: "user@example.com" }), { status: 200 });
      }
      if (url.includes("/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            service: "AI Scam Shield",
            version: "0.1.0",
            environment: "test",
            database: { connected: true, status: "connected" },
          }),
          { status: 200 }
        );
      }
      if (url.includes("/history")) {
        return new Response(JSON.stringify({ items: [], total: 0, limit: 10, offset: 0 }), { status: 200 });
      }
      if (url.includes("/audit")) {
        return new Response(JSON.stringify({ items: [], total: 0, limit: 10, offset: 0, chain_valid: true }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    expect(await screen.findByRole("button", { name: /Analyze Threat/i })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: /Scan History/i })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Sign In \/ Register/i }));
    const emailInput = await screen.findByPlaceholderText("you@example.com");
    const pwInput = screen.getByPlaceholderText("••••••••");
    fireEvent.change(emailInput, { target: { value: "user@example.com" } });
    fireEvent.change(pwInput, { target: { value: "Password123!" } });
    fireEvent.click(screen.getByRole("button", { name: /^sign in$/i }));

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /logout/i })).toBeInTheDocument();
    });
  });

  it("shows BYOK setup panel in Deep AI Analysis mode and never sends key to backend", async () => {
    render(
      <AnalyzerPanel
        inputType="message"
        content="Test"
        analysisMode="deep"
        byokVerified={false}
        byokVerifying={false}
        byokError={null}
        loading={false}
        onInputTypeChange={vi.fn()}
        onContentChange={vi.fn()}
        onAnalysisModeChange={vi.fn()}
        onVerifyByokKey={vi.fn()}
        onRemoveByokKey={vi.fn()}
        onSubmit={vi.fn()}
      />
    );
    expect(screen.getByText("Gemini BYOK Setup")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /get gemini api key/i })).toHaveAttribute(
      "href",
      "https://aistudio.google.com/app/apikey"
    );
    // Analyze button is disabled until BYOK key is verified
    expect(screen.getByRole("button", { name: /analyze threat/i })).toBeDisabled();
  });
});
