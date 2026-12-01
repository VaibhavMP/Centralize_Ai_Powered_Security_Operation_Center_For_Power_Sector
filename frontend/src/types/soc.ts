export type PageKey =
  | "overview"
  | "incidents"
  | "ml-lab"
  | "llm-review"
  | "architecture";

export interface IncidentRecord {
  id: number;
  incident_code: string;
  timestamp: string;
  protocol: string;
  attack_type: string;
  severity: string;
  priority: string;
  status: string;
  source_ip: string;
  destination_ip: string;
  substation_zone: string;
  model_used: string;
  confidence_or_score: number;
  score_type: string;
  description: string;
  recommended_action: string;
  cea_guideline_ref: string;
  evidence_json: string;
  evidence?: Record<string, unknown>;
  source_dataset?: string;
  source_record_index?: number | null;
}

export interface IncidentSummary {
  total_incidents: number;
  by_severity: Record<string, number>;
  by_priority: Record<string, number>;
  by_protocol: Record<string, number>;
  by_status: Record<string, number>;
  by_attack_type: Record<string, number>;
  recent_incidents: Array<{
    id: number;
    incident_code: string;
    timestamp: string;
    protocol: string;
    attack_type: string;
    severity: string;
    priority: string;
    status: string;
    substation_zone: string;
  }>;
  analysis_runs_count: number;
}

export interface IncidentListResponse {
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: IncidentRecord[];
}

export interface ModelsMetadata {
  max_batch_size: number;
  available_joblib_files: string[];
  iec104: {
    model_file: string;
    model_type: string;
    expected_feature_count: number;
    features: string[];
    prediction_contract: Record<string, string>;
    outputs_probability: boolean;
    score_note: string;
    baseline_metrics?: Record<string, unknown>;
  };
  iec61850_ptp: {
    model_file: string;
    model_type: string;
    expected_feature_count: number;
    features: string[];
    class_labels: Record<string, string>;
    classification_threshold: number;
    outputs_probability: boolean;
    baseline_metrics?: Record<string, unknown>;
  };
  dataset_note: string;
}

export interface IEC104Prediction {
  record_index: number;
  prediction_value: number;
  prediction_label: "Anomaly" | "Normal";
  is_anomaly: boolean;
  anomaly_score: number;
  score_type: string;
  note: string;
}

export interface IEC61850Prediction {
  record_index: number;
  prediction_value: number;
  prediction_label: "PTP Attack" | "Normal";
  is_attack: boolean;
  attack_probability: number;
  threshold_used: number;
  classification_threshold: number;
  class_labels: string[];
  class_probabilities: Record<string, number>;
}

export interface LLMReviewResponse {
  review_id: number;
  file_name: string;
  evidence_summary: {
    detected_protocol: string;
    input_format?: string;
    total_rows_uploaded: number;
    rows_analyzed: number;
    column_count: number;
    columns_preview: string[];
    missing_values_total: number;
    model_used: string;
    score_note: string;
    flagged_records: number;
    flagged_rate_pct: number;
    flagged_samples: Array<Record<string, unknown>>;
    numeric_stats: Record<string, { min: number; mean: number; max: number }>;
    ground_truth_summary: {
      label_column_present: boolean;
      tp: number;
      fp: number;
      fn: number;
      tn: number;
    } | null;
    validation_errors: string[];
    category_counts?: Record<string, number>;
  };
  llm_review: {
    analysis_mode: string;
    risk_level: string;
    executive_summary: string;
    findings: string[];
    recommended_actions: string[];
    cea_compliance: string;
    full_markdown: string;
  };
}
