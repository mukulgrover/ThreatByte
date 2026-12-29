"""
AI Threat Intelligence Reasoning & Enrichment Engine using NVIDIA NIM API.
"""
import json
import sys
import re
from pathlib import Path
from typing import Dict, Any, Optional
import requests

# Ensure repository root is on sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.config import (
    NVIDIA_API_KEY,
    NVIDIA_BASE_URL,
    NVIDIA_MODELS,
    CTI_SYSTEM_PROMPT
)

CATEGORIES = [
    "Ransomware", "Data Breach", "0-Day & Exploit", "Nation-State/APT",
    "Cloud & Supply Chain", "Vulnerability / Advisory"
]
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# A model is dropped for the rest of the run once it is retired or keeps failing
MAX_MODEL_FAILURES = 3
_model_failures: Dict[str, int] = {}

def clean_json_text(text: str) -> str:
    """Strip markdown backticks or preambles from LLM JSON response."""
    text = text.strip()
    # Remove markdown ```json ... ``` or ``` ... ```
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\n?", "", text)
        text = re.sub(r"\n?```$", "", text)
    text = text.strip()
    return text

def extract_cves_heuristic(text: str) -> list:
    """Extract CVE-YYYY-NNNNN patterns from text."""
    matches = re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)
    return list(set([m.upper() for m in matches]))

def mentions(text: str, terms: list) -> bool:
    """Whole-word match, so "apt" does not match "laptop" nor "aws" match "laws"."""
    return any(re.search(rf"\b{re.escape(term)}(?:s|\d+)?\b", text) for term in terms)

def fallback_heuristic_enrichment(raw_article: Dict[str, Any]) -> Dict[str, Any]:
    """
    Intelligent local heuristic fallback when NVIDIA API key is not configured
    or during local offline development/testing.
    """
    title = raw_article.get("title", "")
    content = raw_article.get("content", "")
    source = raw_article.get("source", "")
    url = raw_article.get("url", "")
    published_at = raw_article.get("published_at", "")
    combined_text = f"{title} {content}"

    cves = extract_cves_heuristic(combined_text)
    
    # Determine category & severity based on threat keywords
    lower_text = combined_text.lower()
    
    critical_flaw = re.search(r"\bcritical\b.{0,60}\b(?:flaw|vulnerability|bug)", lower_text)

    if mentions(lower_text, ["zero-day", "0-day", "actively exploited", "unauthenticated rce", "critical cve"]):
        category = "0-Day & Exploit"
        severity = "CRITICAL"
    elif mentions(lower_text, ["ransomware", "encryptor", "lockbit", "blackcat", "extortion", "ransom"]):
        category = "Ransomware"
        severity = "HIGH"
    elif mentions(lower_text, ["data breach", "leaked", "records exposed", "hacked database", "breach", "breached", "data leak"]):
        category = "Data Breach"
        severity = "HIGH"
    elif mentions(lower_text, ["apt", "nation-state", "espionage", "russian", "chinese", "iranian", "north korean"]):
        category = "Nation-State/APT"
        severity = "HIGH"
    elif mentions(lower_text, ["cloud", "aws", "azure", "kubernetes", "supply chain", "npm", "pypi"]):
        category = "Cloud & Supply Chain"
        severity = "HIGH" if critical_flaw else "MEDIUM"
    else:
        category = "Vulnerability / Advisory"
        severity = "HIGH" if critical_flaw else "MEDIUM"

    # Extract target vendors
    vendors = []
    known_vendors = ["Microsoft", "Google", "Apple", "Cisco", "Fortinet", "Ivanti", "Palo Alto", "CrowdStrike", "AWS", "VMware", "Linux", "Apache", "Citrix", "SAP"]
    for v in known_vendors:
        if re.search(rf"\b{v}\b", combined_text, re.IGNORECASE):
            vendors.append(v)

    # The feed's own text, cut at a sentence end
    summary = content
    if len(content) > 320:
        cut = content[:320]
        end = max(cut.rfind(". "), cut.rfind("? "), cut.rfind("! "))
        summary = cut[:end + 1] if end > 80 else cut.rsplit(" ", 1)[0] + "…"

    # Only what the feed actually says: no invented score, breakdown or mitigations
    return {
        "title": title,
        "source": source,
        "url": url,
        "published_at": published_at,
        "analysis": "basic",
        "threat_category": category,
        "severity": severity,
        "severity_score": None,
        "target_sectors": [],
        "affected_vendors": vendors,
        "cve_ids": cves,
        "threat_actor": "",
        "executive_summary": summary,
        "technical_breakdown": "",
        "actionable_mitigations": [],
        "telegram_snippet": summary
    }

def headline_only_enrichment(raw_article: Dict[str, Any]) -> Dict[str, Any]:
    """
    Record for a story known only by its headline: a keyword-based category and
    severity, with no summary, score or technical detail invented around it.
    """
    record = fallback_heuristic_enrichment(raw_article)
    record.update({
        "headline_only": True,
        "affected_vendors": [],
        "executive_summary": "",
        "telegram_snippet": ""
    })
    return record

def text_list(value: Any) -> list:
    """The non-empty strings of a model-supplied list."""
    return [v.strip() for v in value if isinstance(v, str) and v.strip()] if isinstance(value, list) else []

def validate_analysis(parsed: Any, raw_article: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Check model output against the schema. Returns None when it is unusable, for
    example when the model echoed the "A | B | C" choices instead of picking one.
    """
    if not isinstance(parsed, dict):
        return None

    severity = str(parsed.get("severity", "")).strip().upper()
    category = next((c for c in CATEGORIES if c.lower() == str(parsed.get("threat_category", "")).strip().lower()), None)
    texts = {k: parsed.get(k) for k in ("executive_summary", "technical_breakdown")}
    if severity not in SEVERITIES or not category or not all(isinstance(t, str) and t.strip() for t in texts.values()):
        return None

    try:
        score = min(10.0, max(0.0, float(parsed.get("severity_score"))))
    except (TypeError, ValueError):
        score = None

    title = raw_article.get("title", "")
    snippet = parsed.get("telegram_snippet")
    actor = parsed.get("threat_actor")
    return {
        "title": title,
        "source": raw_article.get("source"),
        "url": raw_article.get("url"),
        "published_at": raw_article.get("published_at"),
        "analysis": "ai",
        "threat_category": category,
        "severity": severity,
        "severity_score": score,
        "target_sectors": text_list(parsed.get("target_sectors")),
        "affected_vendors": text_list(parsed.get("affected_vendors")),
        # Taken from the article, never from the model, which can make up identifiers
        "cve_ids": extract_cves_heuristic(f"{title} {raw_article.get('content', '')}"),
        "threat_actor": actor if isinstance(actor, str) else "",
        **texts,
        "actionable_mitigations": text_list(parsed.get("actionable_mitigations")),
        "telegram_snippet": snippet if isinstance(snippet, str) and snippet.strip() else texts["executive_summary"]
    }

def analyze_with_nvidia_nim(raw_article: Dict[str, Any], model: str) -> Optional[Dict[str, Any]]:
    """
    Call NVIDIA NIM API to reason through the cyber incident and produce
    a rich structured intelligence dossier.
    """
    if not NVIDIA_API_KEY:
        return None

    content_snippet = (raw_article.get('content') or '')[:1500]
    user_prompt = f"SOURCE: {raw_article.get('source')}\nHEADLINE: {raw_article.get('title')}\nCONTENT: {content_snippet}"

    headers = {
        "Authorization": f"Bearer {NVIDIA_API_KEY}",
        "Content-Type": "application/json"
    }

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": CTI_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt}
        ],
        "temperature": 0.1,
        "max_tokens": 4000
    }

    try:
        url = f"{NVIDIA_BASE_URL}/chat/completions"
        resp = requests.post(url, headers=headers, json=payload, timeout=40)
        
        if resp.status_code == 200:
            data = resp.json()
            # Reasoning models return no content if they use up max_tokens while thinking
            raw_content = data["choices"][0]["message"].get("content") or ""
            cleaned = clean_json_text(raw_content)
            
            # Extract JSON object from output if surrounded by text
            json_match = re.search(r"(\{.*\})", cleaned, re.DOTALL)
            if json_match:
                cleaned = json_match.group(1)

            result = validate_analysis(json.loads(cleaned), raw_article)
            if result:
                _model_failures[model] = 0
                return result
            print(f"[!] {model} returned an incomplete analysis", flush=True)
        else:
            print(f"[!] {model} returned HTTP {resp.status_code}", flush=True)
            if resp.status_code in (401, 403, 404, 410):  # retired or not available to this key
                _model_failures[model] = MAX_MODEL_FAILURES

    except Exception as e:
        print(f"[!] {model} inference error: {type(e).__name__}", flush=True)

    _model_failures[model] = _model_failures.get(model, 0) + 1
    return None

def enrich_article(raw_article: Dict[str, Any]) -> Dict[str, Any]:
    """
    Enriches a raw article using NVIDIA NIM LLM, falling back to local heuristic reasoning
    if API key is not present or an API issue occurs.
    """
    if NVIDIA_API_KEY:
        print(f"    [*] Reasoning with NVIDIA NIM for: {raw_article.get('title')[:60]}...", flush=True)
        for model in NVIDIA_MODELS:
            if _model_failures.get(model, 0) >= MAX_MODEL_FAILURES:
                continue
            enriched = analyze_with_nvidia_nim(raw_article, model)
            if enriched:
                return enriched
        print("    [!] Falling back to local heuristic enrichment...", flush=True)

    return fallback_heuristic_enrichment(raw_article)
