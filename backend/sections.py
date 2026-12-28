"""
Focused intelligence sections: AI-related cyber events and cyberattacks in India.

Each section has its own story quota, so these stories are not crowded out of the
general top-10 briefing. A story may appear both in the briefing and in a section.
"""
import re
import sys
from pathlib import Path
from typing import List, Dict, Any

# Ensure repository root is on sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.config import (
    RSS_FEEDS,
    SECTION_FEEDS,
    SECTION_MAX_ITEMS,
    SECTION_MAX_AGE_HOURS,
    SECTION_MAX_PER_SOURCE,
)
from backend.scraper import fetch_feed_articles
from backend.ai_enricher import enrich_article, headline_only_enrichment

# "AI" is matched case-sensitively so that ordinary words and names are not picked up.
AI_PATTERN = re.compile(
    r"\bAI\b|(?i:\b(?:artificial intelligence|LLMs?|large language models?|generative AI|gen-?AI|"
    r"ChatGPT|OpenAI|Anthropic|Claude|Copilot|Gemini|DeepSeek|Hugging Face|prompt[- ]injections?|"
    r"deepfakes?|voice[- ]clon\w*|agentic|model context protocol|MCP servers?|machine[- ]learning|"
    r"model poisoning)\b)"
)

INDIA_PATTERN = re.compile(
    r"\b(?:India|Indians?|CERT-In|NCIIPC|I4C|UPI|Aadhaar|RBI|NPCI|SEBI|Mumbai|Delhi|Bengaluru|"
    r"Bangalore|Hyderabad|Chennai|Pune|Kolkata|Gurugram|Noida|Ahmedabad|Kerala|AIIMS|BSNL|"
    r"CoinDCX|WazirX)\b|(?i:\bdigital arrest\b)"
)

SECURITY_PATTERN = re.compile(
    r"(?i)\b(?:hack(?:s|ed|er|ers|ing)?|breach(?:es|ed)?|cyber\w*|ransomware|malware|phishing|"
    r"vulnerabilit(?:y|ies)|security flaws?|exploit(?:s|ed|ing)?|data (?:leak|theft)s?|spyware|"
    r"botnet|zero-day|CVE-\d{4}-\d+|scam(?:s|med|mer|mers)?|fraud(?:s|ster|sters)?|DDoS|trojan|"
    r"backdoor|prompt[- ]injections?|jailbreak\w*|deepfakes?|digital arrest|CERT-In)\b"
)

SECTIONS = {
    "ai": AI_PATTERN,
    "india": INDIA_PATTERN,
}

def is_relevant(article: Dict[str, Any], topic: re.Pattern, security_only_source: bool) -> bool:
    """
    A story belongs to a section if its topic is named in the headline (or at least
    twice early in the text) and it is actually about security.
    """
    title = article.get("title", "")
    content = article.get("content", "")[:600]

    on_topic = bool(topic.search(title)) or len(topic.findall(content)) >= 2
    if not on_topic:
        return False

    return security_only_source or bool(SECURITY_PATTERN.search(f"{title} {content}"))

def title_words(title: str) -> set:
    return {w for w in re.findall(r"\w+", title.lower()) if len(w) > 3}

def select_stories(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Pick the newest stories, skipping repeat coverage of the same event and capping
    each publisher. Stories with a summary are chosen ahead of headline-only ones.
    """
    # Stories with a real summary win over headline-only copies of the same event.
    ranked = sorted(candidates, key=lambda a: a["published_at"], reverse=True)
    ranked.sort(key=lambda a: a.get("headline_only", False))

    selected, seen, per_source = [], [], {}

    for art in ranked:
        words = title_words(art["title"])
        # Looser than the general dedup: many outlets reword the same incident.
        if any(words and s and len(words & s) / min(len(words), len(s)) >= 0.5 for s in seen):
            continue
        if per_source.get(art["source"], 0) >= SECTION_MAX_PER_SOURCE:
            continue

        selected.append(art)
        seen.append(words)
        per_source[art["source"]] = per_source.get(art["source"], 0) + 1
        if len(selected) >= SECTION_MAX_ITEMS:
            break

    selected.sort(key=lambda a: a["published_at"], reverse=True)
    return selected

def collect_section_intelligence() -> Dict[str, List[Dict[str, Any]]]:
    """Fetch every general and section feed once, then sort stories into sections."""
    print(f"\n[*] Collecting AI and India sections (last {SECTION_MAX_AGE_HOURS}h)...", flush=True)
    candidates = {name: [] for name in SECTIONS}

    # General feeds are security publications, so they count as security-only sources.
    feeds = [{**f, "security_only": True, "sections": list(SECTIONS)} for f in RSS_FEEDS]
    feeds += SECTION_FEEDS

    for feed in feeds:
        articles = fetch_feed_articles(feed, max_age_hours=SECTION_MAX_AGE_HOURS)
        print(f"    -> {feed['name']}: {len(articles)} recent items", flush=True)
        for art in articles:
            for name in feed["sections"]:
                if is_relevant(art, SECTIONS[name], feed.get("security_only", False)):
                    candidates[name].append(art)

    return {name: select_stories(items) for name, items in candidates.items()}

def build_sections(already_enriched: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """
    Collect and enrich both sections. Stories already analysed for the main briefing
    are reused, so the same article is never sent to the model twice.
    """
    cache = {a.get("url"): a for a in already_enriched}
    result = {}

    for name, articles in collect_section_intelligence().items():
        enriched = []
        for raw in articles:
            url = raw.get("url")
            if url not in cache:
                # A bare headline gives the model nothing to analyse, so don't ask it to.
                cache[url] = headline_only_enrichment(raw) if raw.get("headline_only") else enrich_article(raw)
            enriched.append(cache[url])
        result[name] = enriched
        print(f"[+] Section '{name}': {len(enriched)} stories", flush=True)

    return result

if __name__ == "__main__":
    for section, items in collect_section_intelligence().items():
        print(f"\n=== {section.upper()} ({len(items)}) ===")
        for item in items:
            flag = " [headline]" if item.get("headline_only") else ""
            print(f"- [{item['source']}]{flag} {item['title']}")
