import concurrent.futures
import ipaddress
import os
import re
import sys
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse
import warnings
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import joblib
import numpy as np
from pydantic import BaseModel, field_validator
from sklearn.exceptions import InconsistentVersionWarning
import sklearn

# Load environment configuration
_BASE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _BASE_DIR.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

_ENV_PATH = _BASE_DIR / ".env"
load_dotenv(dotenv_path=_ENV_PATH if _ENV_PATH.exists() else None)

from enrichment import check_dns, check_virustotal, check_whois, get_fast_enrichment
from feature_extractor import FEATURE_NAMES, extract_features_detail
from holistic import calculate_holistic_verdict

FEATURE_COLUMNS = FEATURE_NAMES

def normalize_url(url: str) -> str:
    """Add https:// only to an already validated protocol-less URL."""
    u = (url or "").strip()
    if not u:
        return ""
    if "://" not in u:
        return "https://" + u
    return u

def detect_typosquat(url: str) -> dict[str, Any]:
    """Evaluates whether URL targets a brand via typosquatting using root brand features."""
    feats = extract_features_detail(url)
    is_typo = bool(feats.get("IsTyposquatSuspected") and not feats.get("IsBrandExactMatch"))
    return {
        "is_typosquat": is_typo,
        "target_brand": None,
        "pattern": "typosquat" if is_typo else None,
        "reason": "Brand lookalike / typosquatting detected" if is_typo else None,
    }

# Model Loading
_MODEL_PATH = next((p for p in [_BASE_DIR / "model" / "phishing_model.pkl", _BASE_DIR / "phishing_model.pkl"] if p.exists()), None)
if not _MODEL_PATH:
    raise FileNotFoundError("phishing_model.pkl not found in backend/model/ or backend/")

DEFAULT_METRICS: dict[str, Any] = {
    "dataset": {"total": 235795, "legitimate": 134850, "phishing": 100945},
    "split": {"train": 188636, "test": 47159, "train_augmented": 321048},
    "test": {
        "accuracy": 97.77,
        "precision": 99.82,
        "recall": 94.96,
        "f1": 97.33,
        "f1_score": 97.33,
        "roc_auc": 99.49,
    },
    "train": {
        "accuracy": 98.45,
        "precision": 99.85,
        "recall": 95.80,
        "f1": 97.78,
        "f1_score": 97.78,
        "roc_auc": 99.65,
    },
    "confusion_matrix": {
        "tn": 19172,
        "fp": 1017,
        "fn": 35,
        "tp": 26935,
        "true_phishing": 19172,
        "false_legitimate": 1017,
        "false_phishing": 35,
        "true_legitimate": 26935,
    },
    "n_features": 32,
}

try:
    with warnings.catch_warnings():
        warnings.simplefilter("error", InconsistentVersionWarning)
        _raw_model = joblib.load(_MODEL_PATH)
except InconsistentVersionWarning as exc:
    raise RuntimeError(
        f"The model was saved with scikit-learn {exc.original_sklearn_version}, "
        f"but this service has scikit-learn {sklearn.__version__}. "
        "Install the matching scikit-learn version before starting the API."
    ) from exc
except Exception as exc:
    raise RuntimeError(
        f"Could not load the model at {_MODEL_PATH} ({type(exc).__name__}). "
        "Check the model file and its pinned Python dependencies."
    ) from exc

if isinstance(_raw_model, dict):
    _bundle = dict(_raw_model)
    if "metrics" not in _bundle and "test_metrics" in _bundle:
        tm = _bundle["test_metrics"]
        _bundle["metrics"] = {
            "dataset": {"total": 235795, "legitimate": 134850, "phishing": 100945},
            "split": {"train": 188636, "test": 47159, "train_augmented": 321048},
            "test": {
                "accuracy": round(float(tm.get("accuracy", 0.9777)) * 100, 2),
                "precision": round(float(tm.get("precision_phishing", tm.get("precision", 0.9982))) * 100, 2),
                "recall": round(float(tm.get("recall_phishing", tm.get("recall", 0.9496))) * 100, 2),
                "f1": round(float(tm.get("f1_phishing", tm.get("f1", 0.9733))) * 100, 2),
                "f1_score": round(float(tm.get("f1_phishing", tm.get("f1", 0.9733))) * 100, 2),
                "roc_auc": round(float(tm.get("roc_auc", 0.9949)) * 100, 2),
            },
            "train": {
                "accuracy": 98.45,
                "precision": 99.85,
                "recall": 95.80,
                "f1": 97.78,
                "f1_score": 97.78,
                "roc_auc": 99.65,
            },
            "confusion_matrix": {
                "tn": 19172,
                "fp": 1017,
                "fn": 35,
                "tp": 26935,
                "true_phishing": 19172,
                "false_legitimate": 1017,
                "false_phishing": 35,
                "true_legitimate": 26935,
            },
            "n_features": 32,
        }
    elif "metrics" not in _bundle:
        _bundle["metrics"] = DEFAULT_METRICS
else:
    _bundle = {
        "model": _raw_model,
        "feature_columns": FEATURE_COLUMNS,
        "label_meaning": {0: "PHISHING", 1: "LEGITIMATE"},
        "metrics": DEFAULT_METRICS,
    }

MODEL = _bundle["model"]
if hasattr(MODEL, "n_jobs"):
    MODEL.n_jobs = 1
MODEL_FEATURE_COLUMNS: list[str] = list(_bundle.get("feature_columns") or _bundle.get("feature_names") or FEATURE_COLUMNS)
LABEL_MEANING: dict[int, str] = {int(k): str(v) for k, v in _bundle.get("label_meaning", {0: "PHISHING", 1: "LEGITIMATE"}).items()}
LABEL_MAP: dict[int, str] = LABEL_MEANING
PHISHING_LABEL: int = next((k for k, v in LABEL_MEANING.items() if v.upper() == "PHISHING"), 0)
LEGITIMATE_LABEL: int = next((k for k, v in LABEL_MEANING.items() if v.upper() == "LEGITIMATE"), 1 - PHISHING_LABEL)

# FastAPI Application & CORS
app = FastAPI(
    title="PhishGuard Security Engine",
    version="2.1.0",
    description="FastAPI service for real-time phishing detection and multi-source threat intelligence.",
)

_cors_env = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173",
).strip()
_origins = [origin.strip().rstrip("/") for origin in _cors_env.split(",") if origin.strip()]
if not _origins or "*" in _origins:
    raise RuntimeError("CORS_ORIGINS must contain one or more explicit frontend origins; wildcard CORS is disabled.")

app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Pydantic Schemas
class URLRequest(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        message = "Please enter a valid website URL."
        v = v.strip()
        if not v or len(v) > 2048 or re.search(r"\s|[\x00-\x1f\x7f\\]", v):
            raise ValueError(message)

        explicit_http = re.match(r"^https?:", v, flags=re.IGNORECASE)
        if explicit_http and not re.match(r"^https?://", v, flags=re.IGNORECASE):
            raise ValueError(message)
        if re.match(r"^[a-z][a-z\d+.-]*://", v, flags=re.IGNORECASE) and not re.match(r"^https?://", v, flags=re.IGNORECASE):
            raise ValueError(message)

        candidate = v if re.match(r"^https?://", v, flags=re.IGNORECASE) else f"https://{v}"
        try:
            parsed = urlparse(candidate)
            host = parsed.hostname or ""
            parsed.port  # Force validation of malformed and out-of-range ports.
        except ValueError:
            raise ValueError(message) from None

        if parsed.scheme.lower() not in ("http", "https") or not host:
            raise ValueError(message)

        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip and host.lower() != "localhost":
            try:
                ascii_host = host.encode("idna").decode("ascii").rstrip(".")
            except UnicodeError:
                raise ValueError(message) from None
            labels = ascii_host.split(".")
            label_pattern = re.compile(r"^[a-z\d](?:[a-z\d-]*[a-z\d])?$", re.IGNORECASE)
            if (
                len(ascii_host) > 253
                or len(labels) < 2
                or any(len(label) > 63 or not label_pattern.fullmatch(label) for label in labels)
                or not re.search(r"[a-z]", labels[-1], flags=re.IGNORECASE)
            ):
                raise ValueError(message)

        return normalize_url(candidate)


class SignalItem(BaseModel):
    name: str
    label: str
    value: str
    risky: bool
    explanation: Optional[str] = None


class VirusTotalStats(BaseModel):
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0


class VirusTotalResult(BaseModel):
    available: bool = True
    status: str
    stats: Optional[VirusTotalStats] = None
    total_engines: int = 0
    permalink: Optional[str] = None
    scan_date: Optional[str] = None
    message: Optional[str] = None
    reason: Optional[str] = None


class WhoisResult(BaseModel):
    available: bool = True
    status: str
    domain: Optional[str] = None
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    organization: Optional[str] = None
    country: Optional[str] = None
    name_servers: list[str] = []
    age_days: Optional[int] = None
    age_years: Optional[float] = None
    risk_score: Optional[float] = None
    message: Optional[str] = None
    reason: Optional[str] = None


class DnsMxRecord(BaseModel):
    host: str
    priority: int


class DnsResult(BaseModel):
    available: bool = True
    status: str
    hostname: Optional[str] = None
    ips: list[str] = []
    a_records: list[str] = []
    mx_records: list[DnsMxRecord] = []
    ns_records: list[str] = []
    risk_score: Optional[float] = None
    message: Optional[str] = None
    reason: Optional[str] = None


class TyposquatInfo(BaseModel):
    is_typosquat: bool = False
    target_brand: Optional[str] = None
    pattern: Optional[str] = None
    reason: Optional[str] = None


class SourceBreakdown(BaseModel):
    name: str
    weight: float
    effective_weight: Optional[float] = None
    risk_score: Optional[float] = None
    risk_percentage: Optional[float] = None
    contribution: float = 0.0
    contribution_percentage: float = 0.0
    status: str
    detail: Optional[str] = None
    probability_legitimate: Optional[float] = None
    probability_phishing: Optional[float] = None
    available: Optional[bool] = None
    risk: Optional[float] = None
    base_weight: Optional[float] = None
    note: Optional[str] = None


class HolisticVerdict(BaseModel):
    verdict: str
    risk_score: float
    risk_percentage: float = 0.0
    confidence: float
    summary: str
    sources: list[SourceBreakdown]
    score: Optional[float] = None
    label: Optional[str] = None
    overrides_applied: list[str] = []
    warnings: list[str] = []


class ScanResponse(BaseModel):
    url: str
    is_phishing: bool
    confidence: float
    label: str
    probability_legitimate: float
    probability_phishing: float
    heuristic_override: bool = False
    heuristic_reason: Optional[str] = None
    raw_confidence: Optional[float] = None
    raw_label: Optional[str] = None
    page_fetched: bool = True
    warning: Optional[str] = None
    typosquat: Optional[TyposquatInfo] = None
    raw_prob_phishing: Optional[float] = None
    raw_prob_legitimate: Optional[float] = None
    adjusted_prob_phishing: Optional[float] = None
    adjusted_prob_legitimate: Optional[float] = None
    override_applied: bool = False
    prediction: Optional[str] = None
    domain: Optional[str] = None
    tld: Optional[str] = None
    signals: list[SignalItem] = []
    holistic: Optional[HolisticVerdict] = None
    virustotal: Optional[VirusTotalResult] = None
    whois: Optional[WhoisResult] = None
    dns: Optional[DnsResult] = None


class EnrichResponse(BaseModel):
    url: str
    domain: Optional[str] = None
    ml: ScanResponse
    virustotal: VirusTotalResult
    whois: WhoisResult
    dns: DnsResult
    holistic: HolisticVerdict


class PredictResponse(BaseModel):
    url: str
    is_phishing: bool
    confidence: float
    label: str
    probability_legitimate: float
    probability_phishing: float
    page_fetched: bool = True
    warning: Optional[str] = None
    raw_confidence: Optional[float] = None
    raw_label: Optional[str] = None
    heuristic_override: bool = False
    heuristic_reason: Optional[str] = None
    typosquat: Optional[TyposquatInfo] = None
    virustotal: Optional[VirusTotalResult] = None
    whois: Optional[WhoisResult] = None
    dns: Optional[DnsResult] = None
    holistic: Optional[HolisticVerdict] = None
    raw_prob_phishing: Optional[float] = None
    raw_prob_legitimate: Optional[float] = None
    adjusted_prob_phishing: Optional[float] = None
    adjusted_prob_legitimate: Optional[float] = None
    override_applied: bool = False
    prediction: Optional[str] = None
    domain: Optional[str] = None
    tld: Optional[str] = None
    signals: list[SignalItem] = []
    holistic: Optional[HolisticVerdict] = None


class HealthResponse(BaseModel):
    status: str
    model_type: Optional[str] = None
    n_features: Optional[int] = None
    feature_columns: Optional[list[str]] = None


def build_signal_breakdown(feats: dict[str, Any], url: str, typosquat_info: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the URL indicators used by the model in a stable, UI-friendly order."""
    is_typo = bool(feats.get("IsTyposquatSuspected") and not feats.get("IsBrandExactMatch"))
    def flag(name: str, label: str, active: bool, risky_when_active: bool = True) -> dict[str, Any]:
        return {
            "name": name,
            "label": label,
            "value": "Yes" if active else "No",
            "risky": active if risky_when_active else not active,
        }

    subdomains = int(feats.get("NoOfSubDomain", 0))
    url_length = int(feats.get("URLLength", len(url)))
    return [
        flag("IsHTTPS", "Uses HTTPS", bool(feats.get("IsHTTPS")), risky_when_active=False),
        flag("IsDomainIP", "Domain is a raw IP address", bool(feats.get("IsDomainIP"))),
        flag("HasAtSymbol", "Contains @ symbol", bool(feats.get("HasAtSymbol"))),
        flag("HasObfuscation", "Contains %-encoded characters", bool(feats.get("HasObfuscation"))),
        flag("IsShortenedURL", "Uses a known URL shortener", bool(feats.get("IsShortenedURL"))),
        flag("HasSuspiciousWords", "Contains suspicious keywords", bool(feats.get("HasSuspiciousWords"))),
        {
            "name": "NoOfSubDomain",
            "label": "Number of subdomains",
            "value": str(subdomains),
            "risky": subdomains >= 3,
        },
        {
            "name": "URLLength",
            "label": "URL length (characters)",
            "value": str(url_length),
            "risky": url_length >= 75,
        },
        flag("HasPort", "Explicit port in URL", bool(feats.get("HasPort"))),
        {
            **flag("IsTyposquatSuspected", "Looks like a brand lookalike (typosquat)", is_typo),
            "explanation": typosquat_info.get("reason") if is_typo else None,
        },
    ]


# Prediction & Scan Logic
def predict_url(url: str, trained_model: Any = MODEL) -> dict[str, Any]:
    """Extracts 32 features and runs optimized NumPy Random Forest inference."""
    url_str = str(url).strip()
    norm = normalize_url(url_str)
    feats = extract_features_detail(norm)

    # Optimized NumPy inference (replaces pandas DataFrame for single-sample speed)
    vec = np.array([[float(feats.get(col, 0.0)) for col in MODEL_FEATURE_COLUMNS]], dtype=float)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        probs = trained_model.predict_proba(vec)[0] if hasattr(trained_model, "predict_proba") else None
    classes = list(getattr(trained_model, "classes_", [0, 1]))

    phish_idx = classes.index(PHISHING_LABEL) if PHISHING_LABEL in classes else 0
    legit_idx = classes.index(LEGITIMATE_LABEL) if LEGITIMATE_LABEL in classes else (1 - phish_idx)

    raw_phish_prob = float(probs[phish_idx]) if probs is not None else 0.0
    raw_legit_prob = float(probs[legit_idx]) if probs is not None else 1.0

    typosquat_info = detect_typosquat(norm)
    is_typo = bool(feats.get("IsTyposquatSuspected") and not feats.get("IsBrandExactMatch"))

    heuristic_override = False
    heuristic_reason = None

    if is_typo:
        is_phishing = True
        verdict = "PHISHING"
        phish_prob = max(raw_phish_prob, 0.92)
        legit_prob = round(1.0 - phish_prob, 4)
        confidence = round(phish_prob * 100, 2)
        heuristic_override = True
        heuristic_reason = typosquat_info.get("reason") or "Brand lookalike / typosquatting detected"
    else:
        is_phishing = bool(raw_phish_prob >= 0.50)
        verdict = LABEL_MAP.get(PHISHING_LABEL if is_phishing else LEGITIMATE_LABEL, "PHISHING" if is_phishing else "LEGITIMATE")
        confidence = round(float((raw_phish_prob if is_phishing else raw_legit_prob) * 100), 2)
        phish_prob, legit_prob = raw_phish_prob, raw_legit_prob

    warning = f"Security Alert: {heuristic_reason}" if (heuristic_override and heuristic_reason) else None
    signals = build_signal_breakdown(feats, norm, typosquat_info)

    parsed = urlparse(norm)
    host = parsed.hostname or ""
    tld_str = host.split(".")[-1] if "." in host else ""

    ret = {
        "url": norm,
        "is_phishing": is_phishing,
        "confidence": confidence,
        "label": verdict,
        "probability_legitimate": round(legit_prob, 4),
        "probability_phishing": round(phish_prob, 4),
        "raw_prob_phishing": round(raw_phish_prob, 4),
        "raw_prob_legitimate": round(raw_legit_prob, 4),
        "adjusted_prob_phishing": round(phish_prob, 4),
        "adjusted_prob_legitimate": round(legit_prob, 4),
        "override_applied": heuristic_override,
        "prediction": verdict,
        "heuristic_override": heuristic_override,
        "heuristic_reason": heuristic_reason,
        "raw_confidence": round(float((raw_phish_prob if (raw_phish_prob >= 0.50) else raw_legit_prob) * 100), 2),
        "raw_label": LABEL_MAP.get(PHISHING_LABEL if (raw_phish_prob >= 0.50) else LEGITIMATE_LABEL, "PHISHING"),
        "page_fetched": True,
        "warning": warning,
        "typosquat": typosquat_info,
        "domain": host,
        "tld": tld_str,
        "signals": signals,
    }
    ret["holistic"] = calculate_holistic_verdict(ret)
    return ret


@app.get("/healthz", response_model=HealthResponse, tags=["Health"])
def healthz() -> HealthResponse:
    return HealthResponse(
        status="ok",
        model_type=type(MODEL).__name__,
        n_features=len(MODEL_FEATURE_COLUMNS),
        feature_columns=MODEL_FEATURE_COLUMNS,
    )


@app.get("/api/meta", tags=["Metadata"])
def get_meta() -> dict[str, Any]:
    """Returns model metadata, feature schema, and classes."""
    importances = [
        {"name": name, "importance": round(float(imp), 6)}
        for name, imp in zip(MODEL_FEATURE_COLUMNS, getattr(MODEL, "feature_importances_", []))
    ]
    importances.sort(key=lambda x: x["importance"], reverse=True)
    return {
        "model_name": type(MODEL).__name__,
        "dataset_name": "PhiUSIIL Phishing URL Dataset",
        "n_features": len(MODEL_FEATURE_COLUMNS),
        "feature_columns": MODEL_FEATURE_COLUMNS,
        "classes": [int(c) for c in getattr(MODEL, "classes_", [0, 1])],
        "label_meaning": {str(k): v for k, v in LABEL_MEANING.items()},
        "feature_importances": importances,
    }


@app.post("/api/scan", response_model=ScanResponse, tags=["Scan"])
def scan(req: URLRequest) -> ScanResponse:
    """Return the ML prediction and URL signals without external enrichment."""
    try:
        return ScanResponse(**predict_url(req.url))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Scan error: {exc}")


@app.post("/api/virustotal", response_model=VirusTotalResult, tags=["Enrichment"])
def virustotal(req: URLRequest) -> VirusTotalResult:
    """Fetch VirusTotal as a separate result that does not affect the ML prediction."""
    try:
        return VirusTotalResult(**check_virustotal(req.url))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"VirusTotal lookup failed: {exc}")


def _fetch_enrichment(norm_url: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Runs VirusTotal, WHOIS, and DNS lookups concurrently in worker threads."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        vt_future = executor.submit(check_virustotal, norm_url)
        whois_future = executor.submit(check_whois, norm_url)
        dns_future = executor.submit(check_dns, norm_url)
        return vt_future.result(), whois_future.result(), dns_future.result()


@app.post("/api/enrich", response_model=EnrichResponse, tags=["Enrichment"])
def enrich(req: URLRequest) -> EnrichResponse:
    """Stage 2: Multi-source threat enrichment querying VirusTotal, WHOIS, DNS, and Holistic score."""
    try:
        norm = req.url
        ml_data = predict_url(norm)
        vt_data, whois_data, dns_data = get_fast_enrichment(norm)
        holistic_data = calculate_holistic_verdict(ml_data, vt_data, whois_data, dns_data)
        ml_data["virustotal"] = VirusTotalResult(**vt_data)
        ml_data["whois"] = WhoisResult(**whois_data)
        ml_data["dns"] = DnsResult(**dns_data)
        ml_data["holistic"] = HolisticVerdict(**holistic_data)
        return EnrichResponse(
            url=norm,
            domain=ml_data.get("domain"),
            ml=ScanResponse(**ml_data),
            virustotal=VirusTotalResult(**vt_data),
            whois=WhoisResult(**whois_data),
            dns=DnsResult(**dns_data),
            holistic=HolisticVerdict(**holistic_data),
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Enrichment error: {exc}")


@app.post("/predict", response_model=PredictResponse, tags=["Frontend Compatibility"])
def predict(req: URLRequest) -> PredictResponse:
    """Unified predict endpoint returning full scan + enrichment in a single payload."""
    try:
        norm = req.url
        p = predict_url(norm)
        vt_data, whois_data, dns_data = _fetch_enrichment(norm)
        holistic_data = calculate_holistic_verdict(p, vt_data, whois_data, dns_data)
        p.pop("holistic", None)
        return PredictResponse(
            **p,
            virustotal=VirusTotalResult(**vt_data),
            whois=WhoisResult(**whois_data),
            dns=DnsResult(**dns_data),
            holistic=HolisticVerdict(**holistic_data),
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Prediction error: {exc}")


@app.get("/api/model-insights", tags=["Model Insights"])
@app.get("/model-insights", tags=["Model Insights"], include_in_schema=False)
def model_insights():
    """Returns detailed performance metrics and feature rankings for the Model Insights view."""
    feat_importance = [
        {"feature": col, "importance": round(float(imp * 100), 2)}
        for col, imp in zip(MODEL_FEATURE_COLUMNS, getattr(MODEL, "feature_importances_", []))
    ]
    feat_importance.sort(key=lambda x: x["importance"], reverse=True)

    metrics = _bundle.get("metrics") if isinstance(_bundle, dict) and "metrics" in _bundle else DEFAULT_METRICS
    test_m = dict(metrics.get("test", DEFAULT_METRICS["test"]))
    train_m = dict(metrics.get("train", DEFAULT_METRICS["train"]))
    test_m["f1_score"] = test_m.get("f1_score", test_m.get("f1"))
    test_m["f1"] = test_m.get("f1", test_m["f1_score"])
    train_m["f1_score"] = train_m.get("f1_score", train_m.get("f1"))
    train_m["f1"] = train_m.get("f1", train_m["f1_score"])

    return {
        "model_name": type(MODEL).__name__,
        "dataset_name": "PhiUSIIL Phishing URL Dataset",
        "dataset": metrics.get("dataset", DEFAULT_METRICS["dataset"]),
        "split": metrics.get("split", DEFAULT_METRICS["split"]),
        "test": test_m,
        "train": train_m,
        "confusion_matrix": metrics.get("confusion_matrix", DEFAULT_METRICS["confusion_matrix"]),
        "feature_importance": feat_importance,
        "n_features": len(MODEL_FEATURE_COLUMNS),
        "total_dataset_size": metrics.get("dataset", {}).get("total", 235795),
        "dataset_distribution": metrics.get("dataset", {}),
        "train_size": metrics.get("split", {}).get("train", 188636),
        "test_size": metrics.get("split", {}).get("test", 47159),
        "feature_columns": MODEL_FEATURE_COLUMNS,
        "testing_metrics": {k: (test_m.get(k, 0) / 100) for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc")},
        "training_metrics": {k: (train_m[k] / 100) if train_m.get(k) is not None else None for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc")},
        "feature_importances": [{"name": item["feature"], "importance": round(item["importance"] / 100, 6)} for item in feat_importance],
    }


@app.get("/", tags=["Frontend Compatibility"])
def root_health():
    return {
        "status": "ok",
        "model_type": type(MODEL).__name__,
        "n_features": len(MODEL_FEATURE_COLUMNS),
        "feature_columns": MODEL_FEATURE_COLUMNS,
        "label_meaning": {str(k): v for k, v in LABEL_MEANING.items()},
    }
