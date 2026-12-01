import type {
  IEC104Prediction,
  IEC61850Prediction,
  IncidentListResponse,
  IncidentRecord,
  IncidentSummary,
  LLMReviewResponse,
  ModelsMetadata,
} from "../types/soc";

const API_BASE = "";

async function handleJson<T>(resp: Response): Promise<T> {
  if (!resp.ok) {
    let message = `HTTP ${resp.status}`;
    try {
      const errBody = await resp.json();
      if (errBody?.detail) {
        message = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(message);
  }
  return (await resp.json()) as T;
}

export async function fetchHealth(): Promise<{ status: string; project_id: string; mode: string }> {
  const resp = await fetch(`${API_BASE}/api/health`);
  return handleJson(resp);
}

export async function fetchModelsMetadata(): Promise<ModelsMetadata> {
  const resp = await fetch(`${API_BASE}/api/detection/models`);
  return handleJson(resp);
}

export async function fetchSampleCsvText(protocol: "iec104" | "iec61850" | "malformed"): Promise<string> {
  const resp = await fetch(`${API_BASE}/api/detection/sample-csv/${protocol}`);
  if (!resp.ok) {
    throw new Error(`Unable to fetch sample CSV (${resp.status})`);
  }
  return resp.text();
}

export async function detectIEC104Batch(records: Array<Record<string, unknown>>): Promise<{
  protocol: string;
  model_used: string;
  total_records: number;
  anomaly_count: number;
  normal_count: number;
  outputs_probability: boolean;
  predictions: IEC104Prediction[];
}> {
  const resp = await fetch(`${API_BASE}/api/detection/iec104`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ records }),
  });
  return handleJson(resp);
}

export async function detectIEC61850Batch(
  records: Array<Record<string, unknown>>,
  threshold = 0.4
): Promise<{
  protocol: string;
  model_used: string;
  total_records: number;
  attack_count: number;
  normal_count: number;
  classification_threshold: number;
  outputs_probability: boolean;
  predictions: IEC61850Prediction[];
}> {
  const resp = await fetch(`${API_BASE}/api/detection/iec61850`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ records, threshold }),
  });
  return handleJson(resp);
}

export async function fetchIncidentSummary(): Promise<IncidentSummary> {
  const resp = await fetch(`${API_BASE}/api/incidents/summary`);
  return handleJson(resp);
}

export async function fetchIncidents(params: {
  protocol?: string;
  severity?: string;
  priority?: string;
  status?: string;
  search?: string;
  page?: number;
  page_size?: number;
}): Promise<IncidentListResponse> {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== "") {
      qs.set(k, String(v));
    }
  });
  const resp = await fetch(`${API_BASE}/api/incidents/?${qs.toString()}`);
  return handleJson(resp);
}

export async function updateIncidentStatus(incidentId: number, status: string): Promise<IncidentRecord> {
  const resp = await fetch(`${API_BASE}/api/incidents/${incidentId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  return handleJson(resp);
}

export async function createIncidentFromDetection(payload: {
  protocol: string;
  attack_type: string;
  substation_zone: string;
  model_used: string;
  confidence_or_score: number;
  score_type: string;
  source_dataset: string;
  source_record_index: number;
  evidence: Record<string, unknown>;
}): Promise<IncidentRecord> {
  const resp = await fetch(`${API_BASE}/api/incidents/from-detection`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return handleJson(resp);
}

export async function explainIncidentWithAI(incidentId: number): Promise<{
  incident_id: number;
  incident_code: string;
  analysis_mode: string;
  explanation_markdown: string;
}> {
  const resp = await fetch(`${API_BASE}/api/llm/explain-incident/${incidentId}`, {
    method: "POST",
  });
  return handleJson(resp);
}

export async function submitFileForLLMReview(params: {
  file: File;
  protocolHint: string;
  threshold: number;
  operatorQuestion: string;
  provider: string;
  apiKey: string;
}): Promise<LLMReviewResponse> {
  const form = new FormData();
  form.append("file", params.file);
  form.append("protocol_hint", params.protocolHint);
  form.append("threshold", String(params.threshold));
  form.append("operator_question", params.operatorQuestion);
  form.append("provider", params.provider);
  if (params.apiKey.trim()) {
    form.append("api_key", params.apiKey.trim());
  }
  const resp = await fetch(`${API_BASE}/api/llm/review-dataset`, {
    method: "POST",
    body: form,
  });
  return handleJson(resp);
}

export async function submitTextForLLMReview(params: {
  datasetName: string;
  content: string;
  protocolHint: string;
  threshold: number;
  operatorQuestion: string;
  provider: string;
  apiKey: string;
}): Promise<LLMReviewResponse> {
  const resp = await fetch(`${API_BASE}/api/llm/review-text`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      dataset_name: params.datasetName,
      content: params.content,
      protocol_hint: params.protocolHint,
      threshold: params.threshold,
      operator_question: params.operatorQuestion,
      provider: params.provider,
      api_key: params.apiKey.trim() || null,
    }),
  });
  return handleJson(resp);
}

export async function askLLMFollowUp(params: {
  reviewId: number;
  question: string;
  provider?: string;
  apiKey?: string;
}): Promise<{ answer: string; analysis_mode: string }> {
  const resp = await fetch(`${API_BASE}/api/llm/follow-up`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      review_id: params.reviewId,
      question: params.question,
      provider: params.provider || "auto",
      api_key: params.apiKey?.trim() || null,
    }),
  });
  return handleJson(resp);
}

export async function fetchLLMHistory(): Promise<
  Array<{
    id: number;
    created_at: string;
    run_type: string;
    file_name: string;
    protocol: string;
    total_records: number;
    flagged_records: number;
  }>
> {
  const resp = await fetch(`${API_BASE}/api/llm/history`);
  return handleJson(resp);
}
