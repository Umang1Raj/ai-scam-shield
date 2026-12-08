import { beforeEach, describe, expect, it, vi } from "vitest";
import { runGeminiDeepAnalysis, verifyGeminiKey } from "../api/geminiByok";
import type { ScamAnalysisResult } from "../types/scam";

const mockList = vi.fn();
const mockGenerateContent = vi.fn();

vi.mock("@google/genai", () => ({
  GoogleGenAI: vi.fn().mockImplementation(function () {
    return {
      models: {
        list: mockList,
        generateContent: mockGenerateContent,
      },
    };
  }),
}));

const BASE_DETERMINISTIC: ScamAnalysisResult = {
  verdict: "suspicious",
  risk_score: 45,
  summary: "Suspicious indicators detected.",
  evidence: ["Urgent language"],
  recommended_actions: ["Do not click links."],
  heuristic_findings: [{ code: "URGENCY_TACTIC", severity: "medium", description: "Urgency" }],
  redactions: { redaction_count: 0, detected_types: [] },
  provider_used: "deterministic-only",
};

describe("Gemini BYOK dynamic model discovery and fallback", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  it("discovers compatible models, prefers stable flash, and does not persist key", async () => {
    mockList.mockResolvedValue([
      { name: "models/gemini-2.0-flash-exp", supportedActions: ["generateContent"] },
      { name: "models/gemini-2.5-flash", supportedActions: ["generateContent"] },
      { name: "models/embedding-001", supportedActions: ["embedContent"] },
    ]);
    mockGenerateContent.mockResolvedValue({ text: "OK" });

    const res = await verifyGeminiKey("AIzaTestKey123");
    expect(res.selectedModel).toBe("gemini-2.5-flash");
    expect(res.discoveredCount).toBe(2);
    expect(res.compatibleModels).toEqual(["gemini-2.5-flash", "gemini-2.0-flash-exp"]);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("fails clearly when no compatible models support generateContent", async () => {
    mockList.mockResolvedValue([{ name: "models/embedding-001", supportedActions: ["embedContent"] }]);
    await expect(verifyGeminiKey("AIzaTestKey123")).rejects.toThrow(/No compatible Gemini models/i);
  });

  it("falls back to next compatible model when first model is unavailable", async () => {
    mockList.mockResolvedValue([
      { name: "models/gemini-2.5-flash", supportedActions: ["generateContent"] },
      { name: "models/gemini-2.0-flash", supportedActions: ["generateContent"] },
    ]);
    mockGenerateContent
      .mockRejectedValueOnce(new Error("404 model not found"))
      .mockResolvedValueOnce({ text: "OK" });

    const res = await verifyGeminiKey("AIzaTestKey123");
    expect(res.selectedModel).toBe("gemini-2.0-flash");
  });

  it("does not retry on invalid API key, quota exhaustion, or network failure", async () => {
    mockList.mockResolvedValue([
      { name: "models/gemini-2.5-flash", supportedActions: ["generateContent"] },
      { name: "models/gemini-2.0-flash", supportedActions: ["generateContent"] },
    ]);

    mockGenerateContent.mockRejectedValueOnce(new Error("401 API key not valid"));
    await expect(verifyGeminiKey("bad-key")).rejects.toThrow(/Invalid, unauthorized/i);
    expect(mockGenerateContent).toHaveBeenCalledTimes(1);

    mockGenerateContent.mockRejectedValueOnce(new Error("429 quota exceeded"));
    await expect(verifyGeminiKey("quota-key")).rejects.toThrow(/quota/i);
    expect(mockGenerateContent).toHaveBeenCalledTimes(2);

    mockGenerateContent.mockRejectedValueOnce(new Error("Failed to fetch: network error"));
    await expect(verifyGeminiKey("net-key")).rejects.toThrow(/Unable to reach Google Gemini API/i);
    expect(mockGenerateContent).toHaveBeenCalledTimes(3);
  });

  it("falls back to another validated model if selected model becomes unavailable during analysis", async () => {
    mockGenerateContent
      .mockRejectedValueOnce(new Error("404 model not found"))
      .mockResolvedValueOnce({
        text: JSON.stringify({
          summary: "Phishing attempt.",
          ai_risk_score: 85,
          evidence: ["Impersonation"],
          recommended_actions: ["Block sender"],
        }),
      });

    const result = await runGeminiDeepAnalysis(
      "AIzaTestKey123",
      "Urgent bank alert",
      "sms",
      BASE_DETERMINISTIC,
      ["gemini-2.5-flash", "gemini-2.0-flash"]
    );
    expect(result.verdict).toBe("scam");
    expect(result.risk_score).toBe(85);
    expect(result.provider_used).toBe("gemini-byok (gemini-2.0-flash)");
  });
});
