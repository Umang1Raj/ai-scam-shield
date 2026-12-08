import { GoogleGenAI } from "@google/genai";
import type { InputType, ScamAnalysisResult } from "../types/scam";

export interface GeminiDiscoveryResult {
  selectedModel: string;
  compatibleModels: string[];
  discoveredCount: number;
}

type ErrorCategory = "auth" | "quota" | "network" | "model_unavailable" | "unknown";

function classifyGeminiError(err: unknown): { category: ErrorCategory; message: string } {
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  if (
    msg.includes("401") ||
    msg.includes("403") ||
    msg.includes("api key") ||
    msg.includes("permission") ||
    msg.includes("unauthorized") ||
    msg.includes("billing")
  ) {
    return {
      category: "auth",
      message: "Invalid, unauthorized, or billing-restricted Gemini API key.",
    };
  }
  if (msg.includes("429") || msg.includes("quota") || msg.includes("rate")) {
    return {
      category: "quota",
      message: "Gemini API quota or rate limit exceeded. You can use Standard Analysis instead.",
    };
  }
  if (
    msg.includes("not found") ||
    msg.includes("404") ||
    msg.includes("unsupported") ||
    msg.includes("not supported") ||
    msg.includes("deprecated")
  ) {
    return {
      category: "model_unavailable",
      message: "Selected Gemini model is unavailable for this key.",
    };
  }
  if (
    msg.includes("network") ||
    msg.includes("fetch") ||
    msg.includes("timeout") ||
    msg.includes("econn") ||
    msg.includes("failed to fetch")
  ) {
    return {
      category: "network",
      message: "Unable to reach Google Gemini API. You can use Standard Analysis instead.",
    };
  }
  return {
    category: "unknown",
    message: "Unable to reach Google Gemini API. You can use Standard Analysis instead.",
  };
}

function normalizeModelName(rawName: string): string {
  return rawName.replace(/^models\//i, "").trim();
}

function scoreModelCandidate(name: string): number {
  const lower = name.toLowerCase();
  if (!lower.includes("gemini")) return 1000;
  if (lower.includes("embedding") || lower.includes("imagen") || lower.includes("veo")) return 999;

  let score = 50;
  if (lower.includes("flash-lite")) score -= 18;
  else if (lower.includes("flash")) score -= 25;
  else if (lower.includes("pro")) score -= 10;

  if (lower.includes("2.5")) score -= 15;
  else if (lower.includes("2.0")) score -= 12;
  else if (lower.includes("1.5")) score -= 8;

  if (lower.includes("exp") || lower.includes("experimental") || lower.includes("preview")) {
    score += 40;
  }
  if (lower.includes("deprecated")) {
    score += 100;
  }
  return score;
}

export async function discoverCompatibleModels(ai: GoogleGenAI): Promise<string[]> {
  const pager = await ai.models.list();
  const rawModels: Array<{
    name?: string;
    supportedActions?: string[];
    supportedGenerationMethods?: string[];
  }> = [];

  if (Array.isArray(pager)) {
    rawModels.push(...pager);
  } else if (pager && typeof pager === "object") {
    const obj = pager as unknown as {
      page?: typeof rawModels;
      models?: typeof rawModels;
      [Symbol.asyncIterator]?: () => AsyncIterator<(typeof rawModels)[number]>;
    };
    if (typeof obj[Symbol.asyncIterator] === "function") {
      for await (const item of pager as AsyncIterable<(typeof rawModels)[number]>) {
        rawModels.push(item);
      }
    } else if (Array.isArray(obj.page)) {
      rawModels.push(...obj.page);
    } else if (Array.isArray(obj.models)) {
      rawModels.push(...obj.models);
    }
  }

  const compatible = rawModels
    .filter((m) => {
      const actions = m.supportedActions ?? m.supportedGenerationMethods ?? [];
      return actions.some((a) => a.toLowerCase() === "generatecontent");
    })
    .map((m) => normalizeModelName(m.name || ""))
    .filter(Boolean);

  return Array.from(new Set(compatible)).sort(
    (a, b) => scoreModelCandidate(a) - scoreModelCandidate(b)
  );
}

export async function verifyGeminiKey(apiKey: string): Promise<GeminiDiscoveryResult> {
  const trimmed = apiKey.trim();
  if (!trimmed) {
    throw new Error("Please enter a Gemini API key.");
  }

  const ai = new GoogleGenAI({ apiKey: trimmed });
  let compatibleModels: string[];
  try {
    compatibleModels = await discoverCompatibleModels(ai);
  } catch (err) {
    throw new Error(classifyGeminiError(err).message);
  }

  if (compatibleModels.length === 0) {
    throw new Error(
      "No compatible Gemini models supporting generateContent were found for this key. You can use Standard Analysis instead."
    );
  }

  let lastModelError = "No compatible Gemini model responded successfully.";
  for (const model of compatibleModels) {
    try {
      await ai.models.generateContent({
        model,
        contents: "Reply with OK",
      });
      return {
        selectedModel: model,
        compatibleModels,
        discoveredCount: compatibleModels.length,
      };
    } catch (err) {
      const classified = classifyGeminiError(err);
      if (classified.category !== "model_unavailable") {
        throw new Error(classified.message);
      }
      lastModelError = classified.message;
    }
  }

  throw new Error(`${lastModelError} You can use Standard Analysis instead.`);
}

export async function runGeminiDeepAnalysis(
  apiKey: string,
  content: string,
  inputType: InputType,
  deterministic: ScamAnalysisResult,
  models: string | string[]
): Promise<ScamAnalysisResult> {
  const candidateModels = (Array.isArray(models) ? models : [models]).filter(Boolean);
  if (candidateModels.length === 0) {
    throw new Error("No validated Gemini model is available. Please verify your key again.");
  }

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

  let lastError = "Unable to reach Google Gemini API. You can use Standard Analysis instead.";
  for (const model of candidateModels) {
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
        provider_used: `gemini-byok (${model})`,
      };
    } catch (err) {
      const classified = classifyGeminiError(err);
      if (classified.category !== "model_unavailable") {
        throw new Error(classified.message);
      }
      lastError = classified.message;
    }
  }

  throw new Error(lastError);
}
