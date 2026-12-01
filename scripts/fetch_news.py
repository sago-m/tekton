#!/usr/bin/env python3
"""Collect daily security, AI, and vulnerability updates from RSS and public data feeds."""
from __future__ import annotations

import datetime as dt
import email.utils
import gzip
import hashlib
import html
import json
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

try:
    from youtube_transcript_api import YouTubeTranscriptApi
except ImportError:
    YouTubeTranscriptApi = None

ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = ROOT / "news.json"
VIDEO_FILE = ROOT / "videos.json"
PODCAST_FILE = ROOT / "podcasts.json"
FEEDS = [
    ("CISA advisories", "vuln", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("CERT-EU", "vuln", "https://cert.europa.eu/publications/security-advisories-rss"),
    ("BleepingComputer", "cyber", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "cyber", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "cyber", "https://krebsonsecurity.com/feed/"),
    ("Unit 42", "cyber", "https://unit42.paloaltonetworks.com/feed/"),
    ("OpenAI News", "ai", "https://openai.com/news/rss.xml"),
    ("Google AI", "ai", "https://blog.google/technology/ai/rss/"),
    ("Google DeepMind", "ai", "https://deepmind.google/blog/rss.xml"),
    ("Hugging Face", "ai", "https://huggingface.co/blog/feed.xml"),
    ("arXiv cs.AI", "ai", "https://rss.arxiv.org/rss/cs.AI"),
]
FEED_LIMITS = {"Hugging Face": 5, "arXiv cs.AI": 4}
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_RECENT_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
NVD_DAILY_LIMIT = 8
YOUTUBE_CHANNELS = [
    ("Google DeepMind", "ai", "UCP7jMXSY2xbc3KCAE0MHQ-A"),
    ("IBM Technology", "ai", "UCKWaEZ-_VweaEx1j62do_vQ"),
    ("John Hammond", "cyber", "UCVeW9qkBjo3zosnqUbG7CFw"),
    ("LiveOverflow", "cyber", "UClcE-kVhqyiHCcjYwcpfj9w"),
    ("Computerphile", "mixed", "UC9-y-6csu5WGm29I7JiwpnA"),
]
PODCAST_CHANNELS = [
    ("The Diary Of A CEO", "UCGq-a57w-aPwyi3pW7XLiHw"),
]
TRANSCRIPT_STOPWORDS = {
    "about", "after", "again", "also", "because", "before", "being", "could",
    "does", "doing", "during", "from", "have", "having", "into", "just",
    "more", "most", "only", "other", "over", "same", "some", "such", "than",
    "that", "their", "them", "then", "there", "these", "they", "this",
    "those", "through", "very", "what", "when", "where", "which", "while",
    "will", "with", "would", "your", "you", "you're", "we", "our", "and",
    "are", "for", "not", "but", "was", "were", "the", "a", "an", "to",
    "of", "in", "on", "is", "it", "as", "at", "be", "by", "or", "if",
}
VIDEO_KEYWORDS = re.compile(
    r"\b(ai|artificial intelligence|machine learning|cyber|security|privacy|"
    r"malware|hacking|vulnerabilit|phishing|ransomware|deepfake|llm|"
    r"large language model|encryption|exploit|threat|data breach)\b",
    re.IGNORECASE,
)
UTC = dt.timezone.utc

DAILY_STATEMENTS = [
    "Stay curious about AI. Stay ready for the risks that come with it.",
    "Learn one new thing about AI today; make tomorrow safer for everyone.",
    "Curiosity is your best defense: keep learning how AI and security are changing.",
    "Understand the tools shaping tomorrow, and help make them safer.",
    "Every small step in learning AI or security builds a more confident future.",
    "Ask better questions about AI today. Make smarter choices online tomorrow.",
    "Keep learning, keep questioning, and help technology work for people.",
    "AI moves fast. Your curiosity can help you move wisely.",
    "Learn how the digital world works; you’ll be better prepared to shape it.",
    "Build your AI knowledge and your security instincts, one day at a time.",
    "Stay informed today so you can use tomorrow’s technology with confidence.",
    "Curiosity turns unfamiliar technology into something you can understand.",
    "Know more about AI. Protect more of what matters.",
    "Learn the possibilities of AI and the habits that keep people safe.",
    "Technology changes daily; a few minutes of learning can keep you a step ahead.",
    "Be curious about what AI can do—and thoughtful about how it should be used.",
    "Your next great idea starts with staying informed and asking why.",
    "Learn the digital basics. Make confident choices in a changing world.",
    "Security starts with awareness; progress starts with curiosity.",
    "Keep up with AI and cybersecurity so you can be part of what comes next.",
    "Small daily learning makes big technology feel easier to understand.",
    "Stay curious, share what you learn, and help others feel safer online.",
    "Make today the day you understand one more piece of the AI puzzle.",
    "Learn how new technology works before it changes the way you work.",
    "Be ready for change: understand AI, notice risks, and keep asking questions.",
    "Better informed people build a safer, more human digital future.",
    "Explore what AI can unlock, and learn how to use it responsibly.",
    "Confidence grows when you keep learning about the tools around you.",
    "Don’t just watch technology change—learn enough to help guide it.",
    "One new insight today can make you safer and more capable tomorrow."
]


def daily_statement(day: dt.date) -> str:
    """Pick a short motivational line that changes with the London calendar day."""
    return DAILY_STATEMENTS[day.toordinal() % len(DAILY_STATEMENTS)]


def plain_text(value: str) -> str:
    value = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", value or "")
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(value)).strip()


def parse_date(item: ET.Element) -> dt.datetime | None:
    for key in ("pubDate", "published", "updated", "date"):
        node = item.find(key)
        if node is None:
            node = item.find(f"{{http://www.w3.org/2005/Atom}}{key}")
        if node is None or not (node.text or "").strip():
            continue
        raw = node.text.strip()
        try:
            parsed = email.utils.parsedate_to_datetime(raw)
        except (TypeError, ValueError, OverflowError):
            try:
                parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    return None


def item_text(item: ET.Element, names: tuple[str, ...]) -> str:
    for name in names:
        node = item.find(name)
        if node is None:
            node = item.find(f"{{http://www.w3.org/2005/Atom}}{name}")
        if node is not None:
            if name == "link" and node.attrib.get("href"):
                return node.attrib["href"].strip()
            if node.text:
                return node.text.strip()
    return ""


def safe_image_url(value: str) -> str:
    value = html.unescape((value or "").strip())
    if value.startswith("//"):
        value = "https:" + value
    parsed = urlparse(value)
    if parsed.scheme == "https" and parsed.netloc:
        return value
    return ""


def item_image(item: ET.Element) -> str:
    """Return a secure image URL exposed by the story's RSS/Atom metadata."""
    for node in item.iter():
        name = node.tag.rsplit("}", 1)[-1].lower()
        mime = node.attrib.get("type", "").lower()
        medium = node.attrib.get("medium", "").lower()
        candidate = node.attrib.get("url") or node.attrib.get("href") or ""
        is_image_field = name in {"thumbnail", "image"} or (
            name in {"content", "enclosure"}
            and (mime.startswith("image/") or medium == "image")
        ) or (
            name == "link"
            and node.attrib.get("rel", "").lower() in {"enclosure", "thumbnail"}
            and mime.startswith("image/")
        )
        if candidate and is_image_field:
            image = safe_image_url(candidate)
            if image:
                return image

    # Some feeds put the article's image in the HTML description instead of
    # RSS media metadata. Read the image URL only; never render feed HTML.
    for node in item.iter():
        if node.tag.rsplit("}", 1)[-1].lower() not in {"description", "summary", "encoded", "content"}:
            continue
        markup = node.text or ""
        for match in re.finditer(r"(?is)<img\b[^>]*?\bsrc\s*=\s*(['\"])(.*?)\1", markup):
            image = safe_image_url(match.group(2))
            if image:
                return image
    return ""


def fetch_feed(name: str, category: str, url: str) -> list[dict]:
    req = urllib.request.Request(url, headers={"User-Agent": "TeklonNewsBot/1.0 (+daily public RSS collector)", "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"})
    with urllib.request.urlopen(req, timeout=25) as response:
        root = ET.fromstring(response.read())
    results = []
    for item in root.iter():
        if item.tag.rsplit("}", 1)[-1] not in ("item", "entry"):
            continue
        title = plain_text(item_text(item, ("title",)))
        link = item_text(item, ("link", "guid"))
        published = parse_date(item)
        desc = plain_text(item_text(item, ("description", "summary", "content")))
        if not title or not published or not link:
            continue
        parsed = urlparse(link)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            continue
        if len(title) > 240:
            title = title[:237].rstrip() + "…"
        if not desc:
            desc = f"{name} published a new update. Open the original report for details."
        image = item_image(item)
        identity = hashlib.sha256(link.encode("utf-8")).hexdigest()[:16]
        story = {
            "id": identity,
            "category": category,
            "label": {"cyber": "CYBERSECURITY", "ai": "AI & RESEARCH", "vuln": "VULNERABILITY"}[category],
            "time": published.strftime("%H:%M UTC"),
            "publishedAt": published.isoformat(),
            "source": name,
            "title": title,
            "description": desc[:300],
            "summary": desc[:900],
            "detail": desc[:1600] or title,
            "url": link,
        }
        if image:
            story["image"] = image
        results.append(story)
    return results



def fetch_json(url: str) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "TeklonNewsBot/1.0 (+public vulnerability data collector)",
                 "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=35) as response:
        return json.loads(response.read())


def fetch_cisa_kev(today: dt.date) -> tuple[list[dict], set[str]]:
    """Collect only newly added CISA Known Exploited Vulnerabilities."""
    data = fetch_json(CISA_KEV_URL)
    entries = data.get("vulnerabilities", [])
    kev_ids = {item.get("cveID", "") for item in entries if item.get("cveID")}
    stories = []
    for item in entries:
        if item.get("dateAdded") != today.isoformat():
            continue
        cve_id = item.get("cveID", "").strip()
        if not cve_id:
            continue
        published = dt.datetime.combine(today, dt.time.min, tzinfo=UTC)
        description = item.get("shortDescription") or item.get("vulnerabilityName") or cve_id
        action = item.get("requiredAction", "").strip()
        due_date = item.get("dueDate", "").strip()
        ransomware = item.get("knownRansomwareCampaignUse", "").strip()
        detail = description
        if action:
            detail += f"\n\nRequired action: {action}"
        if due_date:
            detail += f"\n\nCISA remediation due date: {due_date}"
        if ransomware:
            detail += f"\n\nKnown ransomware campaign use: {ransomware}"
        stories.append({
            "id": hashlib.sha256(("cisa-kev:" + cve_id).encode("utf-8")).hexdigest()[:16],
            "category": "vuln",
            "label": "VULNERABILITY",
            "time": published.strftime("%H:%M UTC"),
            "publishedAt": published.isoformat(),
            "source": "CISA KEV",
            "title": f"{item.get('vulnerabilityName') or cve_id} ({cve_id})",
            "description": description[:300],
            "summary": detail[:900],
            "detail": detail[:1600],
            "url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve_id}",
        })
    return stories, kev_ids


def nvd_cvss(cve: dict) -> tuple[float, str]:
    """Return the highest available CVSS score and severity label."""
    metrics = cve.get("metrics", {})
    candidates = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key, []):
            value = metric.get("cvssData", {})
            try:
                score = float(value.get("baseScore", 0))
            except (TypeError, ValueError):
                continue
            severity = value.get("baseSeverity") or metric.get("baseSeverity") or ""
            candidates.append((score, str(severity).title()))
    return max(candidates, default=(0.0, ""))


def fetch_nvd_recent(today: dt.date, kev_ids: set[str]) -> list[dict]:
    """Collect today's high and critical CVEs from NVD's recent JSON feed."""
    req = urllib.request.Request(
        NVD_RECENT_URL,
        headers={"User-Agent": "TeklonNewsBot/1.0 (+public vulnerability data collector)",
                 "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=45) as response:
        payload = gzip.decompress(response.read())
    data = json.loads(payload)
    candidates = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "").strip()
        if not cve_id or cve_id in kev_ids or cve.get("vulnStatus") == "Rejected":
            continue
        published_raw = cve.get("published", "")
        try:
            published = dt.datetime.fromisoformat(published_raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if published.tzinfo is None:
            published = published.replace(tzinfo=UTC)
        published = published.astimezone(UTC)
        if published.astimezone(ZoneInfo("Europe/London")).date() != today:
            continue
        score, severity = nvd_cvss(cve)
        if score < 7.0:
            continue
        descriptions = cve.get("descriptions", [])
        description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
        if not description:
            description = f"NVD published {cve_id} as a {severity or 'high'} severity vulnerability."
        detail = description
        if score:
            detail += f"\n\nNVD CVSS score: {score:.1f}" + (f" ({severity})" if severity else "")
        published_iso = published.replace(microsecond=0).isoformat()
        story = {
            "id": hashlib.sha256(("nvd:" + cve_id).encode("utf-8")).hexdigest()[:16],
            "category": "vuln",
            "label": "VULNERABILITY",
            "time": published.strftime("%H:%M UTC"),
            "publishedAt": published_iso,
            "source": "NVD",
            "title": f"{cve_id}: {description[:190]}",
            "description": description[:300],
            "summary": detail[:900],
            "detail": detail[:1600],
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "cvssScore": score,
        }
        candidates.append(story)
    candidates.sort(key=lambda story: (story["cvssScore"], story["publishedAt"]), reverse=True)
    return candidates[:NVD_DAILY_LIMIT]

def video_summary(description: str, title: str, channel: str) -> str:
    """Make a readable short overview from the channel's public video description."""
    cleaned = re.sub(r"https?://\S+", "", description or "")
    cleaned = re.sub(r"(?m)#\w+", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" -–|")
    sentences = re.split(r"(?<=[.!?])\s+", cleaned)
    summary = " ".join(sentence for sentence in sentences if sentence)[:850].strip()
    return summary or f"{channel} shares a recent video about {title}."


def fetch_youtube_channel(name: str, category: str, channel_id: str) -> list[dict]:
    """Read recent public uploads from a curated channel's YouTube Atom feed."""
    url = f"https://www.youtube.com/feeds/videos.xml?channel_id={channel_id}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "TeklonVideoBot/1.0 (+public channel feed reader)",
                 "Accept": "application/atom+xml, application/xml, text/xml"},
    )
    with urllib.request.urlopen(req, timeout=25) as response:
        root = ET.fromstring(response.read())
    results = []
    for item in root.iter():
        if item.tag.rsplit("}", 1)[-1] != "entry":
            continue
        title = plain_text(item_text(item, ("title",)))
        video_id = ""
        description = ""
        thumbnail = ""
        for node in item.iter():
            local = node.tag.rsplit("}", 1)[-1].lower()
            if local == "videoid":
                video_id = (node.text or "").strip()
            elif local in {"description", "summary", "content"} and node.text:
                description = plain_text(node.text)
            elif local == "thumbnail" and node.attrib.get("url"):
                thumbnail = safe_image_url(node.attrib["url"])
        published = parse_date(item)
        if not video_id or not title or not published:
            continue
        if category == "mixed" and not VIDEO_KEYWORDS.search(f"{title} {description}"):
            continue
        video_category = category
        if category == "mixed":
            video_category = "cyber" if re.search(
                r"\b(cyber|security|privacy|malware|hacking|vulnerabilit|phishing|ransomware|encryption|exploit|threat|data breach)\b",
                f"{title} {description}", re.IGNORECASE,
            ) else "ai"
        summary = video_summary(description, title, name)
        watch_url = f"https://www.youtube.com/watch?v={video_id}"
        results.append({
            "id": video_id,
            "category": video_category,
            "source": name,
            "channelUrl": f"https://www.youtube.com/channel/{channel_id}",
            "title": title[:240],
            "description": summary[:260],
            "summary": summary,
            "thumbnail": thumbnail or f"https://i.ytimg.com/vi/{video_id}/hqdefault.jpg",
            "url": watch_url,
            "publishedAt": published.isoformat(),
        })
    return results



def transcript_sentences(text: str, limit: int = 6) -> list[str]:
    """Choose representative transcript sentences for a concise episode review."""
    cleaned = re.sub(r"(?i)\\[(music|applause|laughter|inaudible)\\]", " ", text or "")
    cleaned = re.sub(r"\\s+", " ", cleaned).strip()
    sentences = []
    seen = set()
    for part in re.split(r"(?<=[.!?])\\s+", cleaned):
        sentence = part.strip(" -–|")
        words = re.findall(r"[A-Za-z][A-Za-z'-]{2,}", sentence)
        key = re.sub(r"[^a-z0-9]+", " ", sentence.lower()).strip()
        if len(words) < 9 or len(sentence) < 55 or key in seen:
            continue
        seen.add(key)
        sentences.append((sentence, words))
    if not sentences:
        return []
    frequencies = {}
    for _, words in sentences:
        for word in words:
            term = word.lower().strip("'")
            if term not in TRANSCRIPT_STOPWORDS and len(term) > 3:
                frequencies[term] = frequencies.get(term, 0) + 1
    ranked = []
    total = len(sentences)
    for index, (sentence, words) in enumerate(sentences):
        terms = [word.lower().strip("'") for word in words]
        score = sum(min(frequencies.get(term, 0), 5) for term in terms
                    if term not in TRANSCRIPT_STOPWORDS and len(term) > 3)
        score /= max(1, len(words)) ** 0.5
        position = index / max(1, total - 1)
        if position < 0.025 or position > 0.975:
            score *= 0.72
        elif 0.12 <= position <= 0.88:
            score *= 1.08
        ranked.append((score, index, sentence))
    selected = sorted(sorted(ranked, reverse=True)[:limit], key=lambda item: item[1])
    return [sentence[:360].rstrip() for _, _, sentence in selected]


def make_podcast_summary(transcript: str, description: str, title: str, channel: str) -> tuple[str, list[str], str]:
    """Build a short, readable extractive review and identify its source."""
    points = transcript_sentences(transcript, limit=5) if transcript else []
    if points:
        summary = " ".join(transcript_sentences(transcript, limit=3))
        return summary[:1100], points, "transcript"
    fallback = video_summary(description, title, channel)
    description_points = transcript_sentences(description, limit=4)
    if not description_points:
        description_points = [sentence.strip() for sentence in
                              re.split(r"(?<=[.!?])\\s+", fallback)
                              if len(sentence.strip()) > 35][:4]
    return fallback[:1100], description_points, "description"


def fetch_video_transcript(video_id: str) -> str:
    """Fetch public English captions when YouTube allows this hosted runner."""
    if YouTubeTranscriptApi is None:
        return ""
    try:
        transcript = YouTubeTranscriptApi().fetch(video_id, languages=["en", "en-US"])
        return " ".join(snippet.text for snippet in transcript if getattr(snippet, "text", ""))
    except Exception as exc:
        print(f"Captions unavailable for video {video_id}; using episode description ({exc}).", file=sys.stderr)
        return ""


def update_podcasts() -> None:
    """Store the latest episode and a source-labelled review for each curated podcast."""
    previous = json.loads(PODCAST_FILE.read_text(encoding="utf-8")) if PODCAST_FILE.exists() else {}
    prior_episodes = {item.get("channel"): item for item in previous.get("episodes", [])}
    episodes = []
    errors = []
    for name, channel_id in PODCAST_CHANNELS:
        try:
            uploads = fetch_youtube_channel(name, "podcast", channel_id)
            if not uploads:
                raise ValueError("the channel feed returned no eligible episodes")
            latest = max(uploads, key=lambda item: item.get("publishedAt", ""))
            old = prior_episodes.get(name, {})
            transcript = ""
            if old.get("id") == latest["id"] and old.get("summarySource") == "transcript":
                summary = old.get("summary", "")
                takeaways = old.get("takeaways", [])
                summary_source = "transcript"
            else:
                transcript = fetch_video_transcript(latest["id"])
                summary, takeaways, summary_source = make_podcast_summary(
                    transcript, latest.get("summary", ""), latest["title"], name
                )
            episodes.append({
                "id": latest["id"],
                "source": name,
                "channelUrl": latest["channelUrl"],
                "title": latest["title"],
                "description": latest.get("description", ""),
                "summary": summary,
                "takeaways": takeaways,
                "summarySource": summary_source,
                "thumbnail": latest["thumbnail"],
                "url": latest["url"],
                "publishedAt": latest["publishedAt"],
            })
        except (urllib.error.URLError, TimeoutError, ET.ParseError, OSError, ValueError) as exc:
            errors.append(f"{name}: {exc}")
            if name in prior_episodes:
                episodes.append(prior_episodes[name])
    if not episodes and not previous.get("episodes"):
        print("No podcast episodes were retrieved; the section will show its empty state.", file=sys.stderr)
    PODCAST_FILE.write_text(json.dumps({
        "updatedAt": dt.datetime.now(UTC).replace(microsecond=0).isoformat(),
        "episodes": episodes,
    }, ensure_ascii=False, indent=2) + "\\n", encoding="utf-8")
    print(f"Collected {len(episodes)} latest podcast episode(s).")
    if errors:
        print("Some podcasts could not be refreshed:\\n" + "\\n".join(errors), file=sys.stderr)


def update_videos(today: dt.date) -> None:
    previous = json.loads(VIDEO_FILE.read_text(encoding="utf-8")) if VIDEO_FILE.exists() else {}
    by_id: dict[str, dict] = {
        item["id"]: item for item in previous.get("videos", []) if item.get("id")
    }
    errors = []
    for name, category, channel_id in YOUTUBE_CHANNELS:
        try:
            for item in fetch_youtube_channel(name, category, channel_id):
                published = dt.datetime.fromisoformat(item["publishedAt"]).date()
                if published >= today - dt.timedelta(days=30):
                    by_id[item["id"]] = item
        except (urllib.error.URLError, TimeoutError, ET.ParseError, OSError, ValueError) as exc:
            errors.append(f"{name}: {exc}")
    videos = sorted(by_id.values(), key=lambda item: item.get("publishedAt", ""), reverse=True)
    videos = [item for item in videos if dt.datetime.fromisoformat(item["publishedAt"]).date() >= today - dt.timedelta(days=30)][:24]
    if not videos and not previous.get("videos"):
        print("No YouTube videos were retrieved; the video section will show its empty state.", file=sys.stderr)
    VIDEO_FILE.write_text(json.dumps({
        "updatedAt": dt.datetime.now(UTC).replace(microsecond=0).isoformat(),
        "videos": videos,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Collected {len(videos)} recent YouTube videos from curated channels.")
    if errors:
        print("Some YouTube channels could not be refreshed:\n" + "\n".join(errors), file=sys.stderr)


def main() -> None:
    today = dt.datetime.now(ZoneInfo("Europe/London")).date()
    update_videos(today)
    update_podcasts()
    previous = json.loads(DATA_FILE.read_text(encoding="utf-8")) if DATA_FILE.exists() else {}
    fetched: list[dict] = []
    errors = []
    for name, category, url in FEEDS:
        try:
            items = fetch_feed(name, category, url)
            items.sort(key=lambda story: story["publishedAt"], reverse=True)
            fetched.extend(items[:FEED_LIMITS[name]] if name in FEED_LIMITS else items)
        except (urllib.error.URLError, TimeoutError, ET.ParseError, OSError, ValueError) as exc:
            errors.append(f"{name}: {exc}")
    kev_ids: set[str] = set()
    try:
        kev_stories, kev_ids = fetch_cisa_kev(today)
        fetched.extend(kev_stories)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        errors.append(f"CISA KEV: {exc}")
    try:
        fetched.extend(fetch_nvd_recent(today, kev_ids))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, gzip.BadGzipFile) as exc:
        errors.append(f"NVD recent CVEs: {exc}")
    if not fetched:
        print("No feed items were retrieved; leaving the existing edition untouched.", file=sys.stderr)
        if errors:
            print("\n".join(errors), file=sys.stderr)
        raise SystemExit(1)

    by_url: dict[str, dict] = {}
    for story in fetched:
        old = by_url.get(story["url"])
        if old is None or story["publishedAt"] > old["publishedAt"]:
            by_url[story["url"]] = story
    all_stories = sorted(by_url.values(), key=lambda story: story["publishedAt"], reverse=True)
    archive: dict[str, dict[str, dict]] = {}
    for day, items in (previous.get("archive") or {}).items():
        if day < today.isoformat() and (today - dt.date.fromisoformat(day)).days <= 90:
            archive[day] = {item["url"]: item for item in items if item.get("url")}
    previous_day = previous.get("date")
    if previous_day and previous_day < today.isoformat():
        archive.setdefault(previous_day, {})
        for item in previous.get("stories", []):
            if item.get("url"):
                archive[previous_day][item["url"]] = item
    current, historical = [], []
    cutoff = today - dt.timedelta(days=30)
    for story in all_stories:
        day = dt.datetime.fromisoformat(story["publishedAt"]).date()
        if day == today:
            current.append(story)
        elif cutoff <= day < today:
            archive.setdefault(day.isoformat(), {})[story["url"]] = story
    current = current[:40]
    if current:
        current[0]["featured"] = True
    data = {
        "date": today.isoformat(),
        "dailyStatement": daily_statement(today),
        "updatedAt": dt.datetime.now(UTC).replace(microsecond=0).isoformat(),
        "stories": current,
        "archive": {day: sorted(items.values(), key=lambda item: item.get("publishedAt", ""), reverse=True)[:80]
                    for day, items in sorted(archive.items(), reverse=True) if items},
    }
    DATA_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Collected {len(current)} stories for {today}; archived {sum(map(len, data['archive'].values()))} older stories.")
    if errors:
        print("Some sources could not be refreshed:\n" + "\n".join(errors), file=sys.stderr)


if __name__ == "__main__":
    main()
