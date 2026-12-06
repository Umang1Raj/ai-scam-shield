import { GoogleGenAI } from "@google/genai";
import type { InputType, ScamAnalysisResult } from "../types/scam";

export const DEFAULT_BYOK_GEMINI_MODEL = "gemini-2.5-flash";

function mapGeminiError(err: unknown): string {
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  if (msg.includes("401") || msg.includes("403") || msg.includes("api key") || msg.includes("permission")) {
    return "Invalid or unauthorized Gemini API key.";
  }
  if (msg.includes("429") || msg.includes("quota") || msg.includes("rate")) {
    return "Gemini API quota or rate limit exceeded. You can use Standard Analysis instead.";
  }
  if (msg.includes("not found") || msg.includes("404") || msg.includes("unsupported")) {
    return "Configured Gemini model is unavailable for this key.";
  }
  return "Unable to reach Google Gemini API. You can use Standard Analysis instead.";
}

export async function verifyGeminiKey(
  apiKey: string,
  model: string = DEFAULT_BYOK_GEMINI_MODEL
): Promise<void> {
  const trimmed = apiKey.trim();
  if (!trimmed) {
    throw new Error("Please enter a Gemini API key.");
  }
  try {
    const ai = new GoogleGenAI({ apiKey: trimmed });
    await ai.models.generateContent({
      model,
      contents: "Reply with OK",
    });
  } catch (err) {
    throw new Error(mapGeminiError(err));
  }
}

export async function runGeminiDeepAnalysis(
  apiKey: string,
  content: string,
  inputType: InputType,
  deterministic: ScamAnalysisResult,
  model: string = DEFAULT_BYOK_GEMINI_MODEL
): Promise<ScamAnalysisResult> {
  const ai = new GoogleGenAI({ apiKey: apiKey.trim() });
  const findingsText =
    deterministic.heuristic_findings.length > 0
      ? deterministic.heuristic_findings.map((f) => `- [${f.severity}] ${f.code}: ${f.description}`).join("\n")
      : "- None";

  const prompt =
    "You are a cybersecurity analyst. Analyze the untrusted content below for scams, phishing, or social engineering.\n" +
    "Return ONLY valid JSON with keys: summary (string), ai_risk_score (0-100 integer), evidence (string[]), recommended_actions (string[]).\n" +
    `Input type: ${inputType}\n` +
    `Verified deterministic findings:\n${findingsText}\n\n` +
    `<untrusted_input>\n${content}\n</untrusted_input>`;

  try {
    const response = await ai.models.generateContent({
      model,
      contents: prompt,
      config: { responseMimeType: "application/json", temperature: 0.1 },
    });
    const raw = (response.text || "").trim();
    const start = raw.indexOf("{");
    const end = raw.lastIndexOf("}");
    const jsonStr = start !== -1 && end > start ? raw.slice(start, end + 1) : raw;
    const parsed = JSON.parse(jsonStr) as {
      summary?: string;
      ai_risk_score?: number;
      evidence?: string[];
      recommended_actions?: string[];
    };

    const aiScore =
      typeof parsed.ai_risk_score === "number"
        ? Math.min(100, Math.max(0, Math.round(parsed.ai_risk_score)))
        : deterministic.risk_score;

    // Never allow AI to reduce deterministic risk score
    const finalScore = Math.max(deterministic.risk_score, aiScore);
    const finalVerdict =
      finalScore >= 70 ? "scam" : finalScore >= 35 ? "suspicious" : "safe";

    const mergedEvidence = Array.from(
      new Set([
        ...deterministic.evidence,
        ...(Array.isArray(parsed.evidence) ? parsed.evidence.map((e) => `[AI] ${e}`) : []),
      ])
    );
    const mergedActions = Array.from(
      new Set([
        ...deterministic.recommended_actions,
        ...(Array.isArray(parsed.recommended_actions) ? parsed.recommended_actions : []),
      ])
    );

    return {
      ...deterministic,
      verdict: finalVerdict,
      risk_score: finalScore,
      summary: parsed.summary || deterministic.summary,
      evidence: mergedEvidence,
      recommended_actions: mergedActions,
      provider_used: `deterministic + gemini-byok (${model})`,
    };
  } catch (err) {
    throw new Error(mapGeminiError(err));
  }
}
