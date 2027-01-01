"""Dataset acquisition, cleaning, deduplication, and leakage-free splitting.

IMPORTANT:
- Only downloads public threat-intelligence feed files, benign ranking lists,
  and documented public benign URL feeds (Wikipedia external links API,
  Hacker News Firebase API, StackExchange API, arXiv API, and public XML sitemaps).
- Never visits, resolves, or fetches any URL contained inside a phishing feed.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import random
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import defusedxml.ElementTree as DefusedET
import pandas as pd
import requests
from sklearn.model_selection import StratifiedGroupKFold

from backend.app.config import DATASETS_DIR, PROCESSED_DATASETS_DIR, RAW_DATASETS_DIR
from backend.app.ml.features import TWO_PART_PUBLIC_SUFFIXES, extract_features_from_normalized
from backend.app.ml.url_validator import URLValidationError, validate_and_normalize_url

logger = logging.getLogger(__name__)

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
    "phishing-links-ACTIVE.txt"
)
TRANCO_TOP_1M_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
WIKIPEDIA_API_URL = "https://en.wikipedia.org/w/api.php"
HACKERNEWS_TOP_URL = "https://hacker-news.firebaseio.com/v0/topstories.json"
HACKERNEWS_BEST_URL = "https://hacker-news.firebaseio.com/v0/beststories.json"
HACKERNEWS_ITEM_URL = "https://hacker-news.firebaseio.com/v0/item/{item_id}.json"
STACKEXCHANGE_API_URL = "https://api.stackexchange.com/2.3/questions"
ARXIV_API_URL = "https://export.arxiv.org/api/query"

# Verified public documentation, developer, and business XML sitemaps.
# Note: python.org, github.com, and mozilla.org are intentionally excluded so
# false-positive regression targets remain strictly out-of-sample.
PUBLIC_BENIGN_SITEMAPS: tuple[tuple[str, str], ...] = (
    ("fastapi.tiangolo.com", "https://fastapi.tiangolo.com/sitemap.xml"),
    ("kubernetes.io", "https://kubernetes.io/en/sitemap.xml"),
    ("pytorch.org", "https://pytorch.org/sitemap.xml"),
    ("docs.docker.com", "https://docs.docker.com/sitemap.xml"),
    ("postgresql.org", "https://www.postgresql.org/sitemap.xml"),
    ("cloudflare.com", "https://www.cloudflare.com/sitemap.xml"),
    ("shopify.com", "https://www.shopify.com/sitemap.xml"),
    ("elastic.co", "https://www.elastic.co/sitemap.xml"),
    ("mongodb.com", "https://www.mongodb.com/sitemap.xml"),
    ("redhat.com", "https://www.redhat.com/sitemap.xml"),
)

# Excluded from benign training so key verification domains stay genuinely unseen.
EXCLUDED_EVAL_GROUPS: frozenset[str] = frozenset(
    {"python.org", "github.com", "mozilla.org", "wikipedia.org"}
)

RANDOM_SEED = 42
TARGET_PHISHING_SAMPLES = 11_500
TARGET_BENIGN_SITEMAPS = 2_200
TARGET_BENIGN_DEV_ACADEMIC = 650
TARGET_BENIGN_WIKIPEDIA = 5_150
TARGET_BENIGN_OBSERVED_ROOTS = 600
TARGET_BENIGN_TRANCO_WWW = 1_000
MAX_PER_DOMAIN_BENIGN = 220
TRANCO_POOL_SIZE = 100_000
WIKIPEDIA_BATCHES = 18
REQUEST_TIMEOUT_SECONDS = 45


@dataclass
class DatasetStats:
    """Tracked ingestion and cleaning statistics for dataset provenance."""

    collection_date_utc: str
    random_seed: int
    sources: dict[str, dict[str, str | int]]
    phishing_raw_total: int
    phishing_malformed_or_invalid: int
    phishing_duplicates_removed: int
    phishing_valid_unique: int
    phishing_sampled: int
    benign_raw_pool: int
    benign_malformed_or_invalid: int
    benign_duplicates_removed: int
    benign_overlap_removed: int
    benign_sampled: int
    benign_with_deep_paths: int
    benign_with_query_params: int
    train_rows: int
    test_rows: int
    train_phishing: int
    train_benign: int
    test_phishing: int
    test_benign: int
    unique_train_groups: int
    unique_test_groups: int
    group_overlap_count: int
    limitations: list[str]


def _registrable_domain_group(hostname: str, is_ip: bool) -> str:
    """Compute a leakage-prevention group key (registrable domain or IP)."""
    if is_ip:
        return hostname
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _fetch_wikipedia_extlinks(
    headers: dict[str, str], batches: int = WIKIPEDIA_BATCHES
) -> list[str]:
    """Fetch real-world external URLs from random English Wikipedia articles politely."""
    urls: list[str] = []
    for batch_idx in range(batches):
        try:
            resp = requests.get(
                WIKIPEDIA_API_URL,
                params={
                    "action": "query",
                    "generator": "random",
                    "grnnamespace": 0,
                    "grnlimit": 50,
                    "prop": "extlinks",
                    "ellimit": "max",
                    "format": "json",
                },
                headers=headers,
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
            if resp.status_code == 429:
                logger.info("Wikipedia rate limit reached at batch %d; pausing 3s", batch_idx)
                time.sleep(3.0)
                continue
            resp.raise_for_status()
            pages = resp.json().get("query", {}).get("pages", {})
            for page in pages.values():
                for link in page.get("extlinks", []):
                    href = link.get("*", "").strip()
                    if href:
                        urls.append(href)
            time.sleep(1.0)
        except Exception as exc:
            logger.warning("Wikipedia batch %d failed: %s", batch_idx, exc)
    return urls


def _fetch_hackernews_urls(headers: dict[str, str], max_items: int = 550) -> list[str]:
    """Fetch submitted story URLs from the official Hacker News Firebase API."""
    story_ids: list[int] = []
    for endpoint in (HACKERNEWS_TOP_URL, HACKERNEWS_BEST_URL):
        resp = requests.get(endpoint, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
        resp.raise_for_status()
        story_ids.extend(int(i) for i in resp.json()[:350])

    unique_ids = list(dict.fromkeys(story_ids))[:max_items]

    def _get_item_url(item_id: int) -> str | None:
        try:
            r = requests.get(
                HACKERNEWS_ITEM_URL.format(item_id=item_id),
                headers=headers,
                timeout=15,
            )
            if r.ok:
                data = r.json() or {}
                url = data.get("url")
                if isinstance(url, str) and url.strip():
                    return url.strip()
        except Exception:
            return None
        return None

    urls: list[str] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = [pool.submit(_get_item_url, sid) for sid in unique_ids]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                urls.append(res)
    return urls


def _fetch_stackexchange_and_arxiv_urls(headers: dict[str, str]) -> list[str]:
    """Fetch real developer Q&A and academic paper URLs from StackExchange and arXiv APIs."""
    urls: list[str] = []
    for page in (1, 2):
        try:
            r = requests.get(
                STACKEXCHANGE_API_URL,
                params={
                    "page": page,
                    "pagesize": 100,
                    "order": "desc",
                    "sort": "votes",
                    "site": "stackoverflow",
                },
                headers=headers,
                timeout=20,
            )
            if r.ok:
                for item in r.json().get("items", []):
                    link = item.get("link")
                    if isinstance(link, str) and link.strip():
                        urls.append(link.strip())
        except Exception as exc:
            logger.warning("StackExchange fetch page %d failed: %s", page, exc)

    try:
        r_ax = requests.get(
            ARXIV_API_URL,
            params={"search_query": "cat:cs.CR OR cat:cs.LG", "max_results": 250},
            headers=headers,
            timeout=25,
        )
        if r_ax.ok:
            root = DefusedET.fromstring(r_ax.content)
            for elem in root.iter():
                if elem.tag.lower().endswith("id") and elem.text:
                    txt = elem.text.strip()
                    if txt.startswith("http"):
                        urls.append(txt.replace("http://", "https://", 1))
    except Exception as exc:
        logger.warning("arXiv fetch failed: %s", exc)

    return urls


def _extract_locs_from_xml(xml_bytes: bytes) -> tuple[list[str], list[str]]:
    """Parse XML sitemap bytes safely and return (url_locs, child_sitemap_locs)."""
    root = DefusedET.fromstring(xml_bytes)
    tag_name = root.tag.lower()
    urls: list[str] = []
    child_sitemaps: list[str] = []

    if tag_name.endswith("sitemapindex"):
        for elem in root.iter():
            if elem.tag.lower().endswith("loc") and elem.text:
                child_sitemaps.append(elem.text.strip())
    else:
        for elem in root.iter():
            if elem.tag.lower().endswith("loc") and elem.text:
                urls.append(elem.text.strip())
    return urls, child_sitemaps


def _fetch_sitemap_urls(headers: dict[str, str], max_per_site: int = 250) -> list[str]:
    """Fetch deep documentation and business URLs from documented public XML sitemaps."""
    collected: list[str] = []
    for domain, sitemap_url in PUBLIC_BENIGN_SITEMAPS:
        site_urls: list[str] = []
        try:
            resp = requests.get(sitemap_url, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
            resp.raise_for_status()
            content = (
                gzip.decompress(resp.content)
                if sitemap_url.endswith(".gz")
                else resp.content
            )
            urls, child_sitemaps = _extract_locs_from_xml(content)
            site_urls.extend(urls)
            for child in child_sitemaps[:3]:
                try:
                    c_resp = requests.get(child, headers=headers, timeout=20)
                    if c_resp.ok:
                        c_content = (
                            gzip.decompress(c_resp.content)
                            if child.endswith(".gz")
                            else c_resp.content
                        )
                        c_urls, _ = _extract_locs_from_xml(c_content)
                        site_urls.extend(c_urls)
                except Exception:
                    continue
        except Exception as exc:
            logger.warning("Failed to fetch sitemap for %s: %s", domain, exc)
            continue

        collected.extend(site_urls[:max_per_site])
        logger.info("Fetched %d URLs from %s sitemap", min(len(site_urls), max_per_site), domain)
    return collected


def download_public_feeds(
    raw_dir: Path = RAW_DATASETS_DIR,
    refresh_core_feeds: bool = False,
) -> dict[str, Path]:
    """Download public phishing feeds and genuine benign URL sources into raw_dir."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": "PhishGuard-DatasetBuilder/0.2 (research; offline-ml)"}

    openphish_path = raw_dir / "openphish_feed.txt"
    phishing_db_path = raw_dir / "phishing_db_active.txt"
    tranco_csv_path = raw_dir / "tranco_top_1m.csv"

    if refresh_core_feeds or not openphish_path.exists():
        logger.info("Downloading OpenPhish community feed from %s", OPENPHISH_FEED_URL)
        resp = requests.get(OPENPHISH_FEED_URL, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
        resp.raise_for_status()
        openphish_path.write_text(resp.text, encoding="utf-8")

    if refresh_core_feeds or not phishing_db_path.exists():
        logger.info("Downloading Phishing.Database ACTIVE links from %s", PHISHING_DB_URL)
        resp_pdb = requests.get(PHISHING_DB_URL, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
        resp_pdb.raise_for_status()
        phishing_db_path.write_text(resp_pdb.text, encoding="utf-8")

    if refresh_core_feeds or not tranco_csv_path.exists():
        logger.info("Downloading Tranco Top 1M list from %s", TRANCO_TOP_1M_ZIP_URL)
        resp_tranco = requests.get(
            TRANCO_TOP_1M_ZIP_URL, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS
        )
        resp_tranco.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(resp_tranco.content)) as zf:
            csv_names = [name for name in zf.namelist() if name.endswith(".csv")]
            if not csv_names:
                raise RuntimeError("Downloaded Tranco archive does not contain a CSV file.")
            with zf.open(csv_names[0]) as src:
                tranco_csv_path.write_bytes(src.read())

    wiki_path = raw_dir / "wikipedia_extlinks.txt"
    logger.info("Fetching Wikipedia external links from %s", WIKIPEDIA_API_URL)
    wiki_urls = _fetch_wikipedia_extlinks(headers)
    wiki_path.write_text("\n".join(wiki_urls), encoding="utf-8")

    hn_path = raw_dir / "hackernews_urls.txt"
    logger.info("Fetching Hacker News, StackExchange, and arXiv URLs")
    hn_urls = _fetch_hackernews_urls(headers)
    extra_dev_urls = _fetch_stackexchange_and_arxiv_urls(headers)
    hn_path.write_text("\n".join(hn_urls + extra_dev_urls), encoding="utf-8")

    sitemaps_path = raw_dir / "sitemaps_urls.txt"
    logger.info("Fetching documented public documentation & business sitemaps")
    sitemap_urls = _fetch_sitemap_urls(headers)
    sitemaps_path.write_text("\n".join(sitemap_urls), encoding="utf-8")

    return {
        "openphish": openphish_path,
        "phishing_db": phishing_db_path,
        "tranco": tranco_csv_path,
        "wikipedia": wiki_path,
        "hackernews": hn_path,
        "sitemaps": sitemaps_path,
    }


def _clean_phishing_lines(
    lines: list[str], source_name: str
) -> tuple[list[dict[str, str | int]], int, int]:
    """Validate, normalize, and deduplicate raw phishing URL lines."""
    seen: set[str] = set()
    records: list[dict[str, str | int]] = []
    malformed = 0
    duplicates = 0

    for raw in lines:
        candidate = raw.strip()
        if not candidate or candidate.startswith("#"):
            continue
        try:
            norm = validate_and_normalize_url(candidate)
        except URLValidationError:
            malformed += 1
            continue

        if norm.normalized_url in seen:
            duplicates += 1
            continue
        seen.add(norm.normalized_url)
        records.append(
            {
                "url": norm.normalized_url,
                "hostname": norm.hostname,
                "group": _registrable_domain_group(norm.hostname, norm.is_ip_hostname),
                "label": 1,
                "source": source_name,
            }
        )
    return records, malformed, duplicates


def _collect_benign_candidates(
    raw_urls: list[str],
    source_name: str,
    target_count: int,
    seen_benign_urls: set[str],
    all_phish_hostnames: set[str],
    all_phish_groups: set[str],
    domain_counts: dict[str, int],
    max_per_domain: int,
    rng: random.Random,
    prefer_deep_urls: bool = False,
) -> tuple[list[dict[str, str | int]], int, int, int]:
    """Validate, deduplicate, and sample benign URLs without overlapping phishing domains."""
    candidates = list(raw_urls)
    rng.shuffle(candidates)
    if prefer_deep_urls:
        candidates.sort(key=lambda u: ("?" in u, u.count("/") > 3), reverse=True)

    accepted: list[dict[str, str | int]] = []
    malformed = 0
    duplicates = 0
    overlap_removed = 0

    for raw in candidates:
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            norm = validate_and_normalize_url(stripped)
        except URLValidationError:
            malformed += 1
            continue

        if norm.normalized_url in seen_benign_urls:
            duplicates += 1
            continue

        group = _registrable_domain_group(norm.hostname, norm.is_ip_hostname)
        if group in EXCLUDED_EVAL_GROUPS:
            overlap_removed += 1
            continue

        if norm.hostname in all_phish_hostnames or group in all_phish_groups:
            overlap_removed += 1
            continue

        if domain_counts.get(group, 0) >= max_per_domain:
            continue

        seen_benign_urls.add(norm.normalized_url)
        domain_counts[group] = domain_counts.get(group, 0) + 1
        accepted.append(
            {
                "url": norm.normalized_url,
                "hostname": norm.hostname,
                "group": group,
                "label": 0,
                "source": source_name,
            }
        )
        if len(accepted) >= target_count:
            break

    return accepted, malformed, duplicates, overlap_removed


def prepare_dataset(
    raw_dir: Path = RAW_DATASETS_DIR,
    processed_dir: Path = PROCESSED_DATASETS_DIR,
    metadata_path: Path = DATASETS_DIR / "metadata.json",
    download: bool = True,
    seed: int = RANDOM_SEED,
) -> DatasetStats:
    """Build cleaned, deduplicated, leakage-free train/test CSVs and metadata."""
    rng = random.Random(seed)
    processed_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)

    if download:
        paths = download_public_feeds(raw_dir)
    else:
        paths = {
            "openphish": raw_dir / "openphish_feed.txt",
            "phishing_db": raw_dir / "phishing_db_active.txt",
            "tranco": raw_dir / "tranco_top_1m.csv",
            "wikipedia": raw_dir / "wikipedia_extlinks.txt",
            "hackernews": raw_dir / "hackernews_urls.txt",
            "sitemaps": raw_dir / "sitemaps_urls.txt",
        }

    openphish_lines = paths["openphish"].read_text(encoding="utf-8", errors="ignore").splitlines()
    phishdb_lines = paths["phishing_db"].read_text(encoding="utf-8", errors="ignore").splitlines()

    openphish_clean, op_malformed, op_dups = _clean_phishing_lines(openphish_lines, "openphish")
    phishdb_clean, pdb_malformed, pdb_dups = _clean_phishing_lines(phishdb_lines, "phishing_database")

    seen_phish_urls: set[str] = set()
    all_phish: list[dict[str, str | int]] = []
    cross_feed_dups = 0
    for rec in openphish_clean:
        url = str(rec["url"])
        if url not in seen_phish_urls:
            seen_phish_urls.add(url)
            all_phish.append(rec)

    rng.shuffle(phishdb_clean)
    for rec in phishdb_clean:
        url = str(rec["url"])
        if url in seen_phish_urls:
            cross_feed_dups += 1
            continue
        seen_phish_urls.add(url)
        all_phish.append(rec)

    all_phish_hostnames = {str(r["hostname"]) for r in all_phish}
    all_phish_groups = {str(r["group"]) for r in all_phish}
    phish_sample = all_phish[:TARGET_PHISHING_SAMPLES]

    wiki_raw = (
        paths["wikipedia"].read_text(encoding="utf-8", errors="ignore").splitlines()
        if paths["wikipedia"].exists()
        else []
    )
    hn_raw = (
        paths["hackernews"].read_text(encoding="utf-8", errors="ignore").splitlines()
        if paths["hackernews"].exists()
        else []
    )
    sitemaps_raw = (
        paths["sitemaps"].read_text(encoding="utf-8", errors="ignore").splitlines()
        if paths["sitemaps"].exists()
        else []
    )

    tranco_urls: list[str] = []
    tranco_www_urls: list[str] = []
    with paths["tranco"].open("r", encoding="utf-8", errors="ignore", newline="") as fh:
        reader = csv.reader(fh)
        for idx, row in enumerate(reader):
            if idx >= TRANCO_POOL_SIZE:
                break
            if len(row) >= 2:
                domain = row[1].strip()
                if domain:
                    tranco_urls.append(f"https://{domain}/")
                    if not domain.lower().startswith("www."):
                        tranco_www_urls.append(f"https://www.{domain}/")

    seen_benign_urls: set[str] = set()
    domain_counts: dict[str, int] = {}

    sitemaps_clean, sm_mal, sm_dup, sm_ov = _collect_benign_candidates(
        raw_urls=sitemaps_raw,
        source_name="public_sitemaps",
        target_count=TARGET_BENIGN_SITEMAPS,
        seen_benign_urls=seen_benign_urls,
        all_phish_hostnames=all_phish_hostnames,
        all_phish_groups=all_phish_groups,
        domain_counts=domain_counts,
        max_per_domain=220,
        rng=rng,
        prefer_deep_urls=True,
    )

    hn_clean, hn_mal, hn_dup, hn_ov = _collect_benign_candidates(
        raw_urls=hn_raw,
        source_name="dev_and_academic_apis",
        target_count=TARGET_BENIGN_DEV_ACADEMIC,
        seen_benign_urls=seen_benign_urls,
        all_phish_hostnames=all_phish_hostnames,
        all_phish_groups=all_phish_groups,
        domain_counts=domain_counts,
        max_per_domain=200,
        rng=rng,
    )

    wiki_clean, wk_mal, wk_dup, wk_ov = _collect_benign_candidates(
        raw_urls=wiki_raw,
        source_name="wikipedia_extlinks",
        target_count=TARGET_BENIGN_WIKIPEDIA,
        seen_benign_urls=seen_benign_urls,
        all_phish_hostnames=all_phish_hostnames,
        all_phish_groups=all_phish_groups,
        domain_counts=domain_counts,
        max_per_domain=MAX_PER_DOMAIN_BENIGN,
        rng=rng,
        prefer_deep_urls=False,
    )

    observed_root_candidates = [
        f"https://{rec['hostname']}/"
        for rec in (sitemaps_clean + hn_clean + wiki_clean)
        if str(rec["hostname"]).count(".") >= 2
    ]
    obs_root_clean, obs_mal, obs_dup, obs_ov = _collect_benign_candidates(
        raw_urls=observed_root_candidates,
        source_name="observed_benign_root",
        target_count=TARGET_BENIGN_OBSERVED_ROOTS,
        seen_benign_urls=seen_benign_urls,
        all_phish_hostnames=all_phish_hostnames,
        all_phish_groups=all_phish_groups,
        domain_counts=domain_counts,
        max_per_domain=MAX_PER_DOMAIN_BENIGN + 2,
        rng=rng,
    )

    tranco_www_clean, twww_mal, twww_dup, twww_ov = _collect_benign_candidates(
        raw_urls=tranco_www_urls,
        source_name="tranco_www_root",
        target_count=TARGET_BENIGN_TRANCO_WWW,
        seen_benign_urls=seen_benign_urls,
        all_phish_hostnames=all_phish_hostnames,
        all_phish_groups=all_phish_groups,
        domain_counts=domain_counts,
        max_per_domain=5,
        rng=rng,
    )

    remaining_benign_target = max(
        0,
        len(phish_sample)
        - (
            len(sitemaps_clean)
            + len(hn_clean)
            + len(wiki_clean)
            + len(obs_root_clean)
            + len(tranco_www_clean)
        ),
    )
    tranco_clean, tr_mal, tr_dup, tr_ov = _collect_benign_candidates(
        raw_urls=tranco_urls,
        source_name="tranco_top_1m",
        target_count=remaining_benign_target,
        seen_benign_urls=seen_benign_urls,
        all_phish_hostnames=all_phish_hostnames,
        all_phish_groups=all_phish_groups,
        domain_counts=domain_counts,
        max_per_domain=5,
        rng=rng,
    )

    benign_sample = (
        sitemaps_clean
        + hn_clean
        + wiki_clean
        + obs_root_clean
        + tranco_www_clean
        + tranco_clean
    )
    combined = phish_sample + benign_sample
    rng.shuffle(combined)

    rows: list[dict[str, object]] = []
    benign_deep_paths = 0
    benign_query_params = 0
    for rec in combined:
        norm = validate_and_normalize_url(str(rec["url"]))
        feat_res = extract_features_from_normalized(norm)
        if int(rec["label"]) == 0:
            if len(norm.path) > 1:
                benign_deep_paths += 1
            if norm.query:
                benign_query_params += 1
        row: dict[str, object] = {
            "url": norm.normalized_url,
            "hostname": norm.hostname,
            "group": rec["group"],
            "label": int(rec["label"]),
            "source": rec["source"],
        }
        row.update(feat_res.features)
        rows.append(row)

    df = pd.DataFrame(rows)

    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    train_idx, test_idx = next(splitter.split(df, df["label"], groups=df["group"]))
    train_df = df.iloc[train_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)

    train_groups = set(train_df["group"].astype(str))
    test_groups = set(test_df["group"].astype(str))
    group_overlap = len(train_groups & test_groups)
    assert group_overlap == 0, f"Dataset leakage detected: {group_overlap} shared groups!"

    train_df.to_csv(processed_dir / "train.csv", index=False)
    test_df.to_csv(processed_dir / "test.csv", index=False)

    collection_date = datetime.now(timezone.utc).isoformat()
    limitations = [
        (
            "Benign URLs combine Tranco Top-1M root domains with deep-path and query-parameter "
            "URLs from Wikipedia external links, Hacker News, StackExchange, arXiv, and public "
            "documentation/business XML sitemaps; however, authenticated SaaS URLs and dynamic "
            "single-page-app tokens remain underrepresented."
        ),
        (
            "Tranco domains are normalized as bare 'https://<domain>/' without 'www.', whereas "
            "real websites and phishing feeds frequently include a single subdomain ('www.' or "
            "abused hosts). Short single-subdomain URLs without deep paths can therefore inherit "
            "elevated statistical risk unless full-homepage variants are also crawled."
        ),
        (
            "Public phishing feeds (OpenPhish and Phishing.Database) contain very few raw IP-literal "
            "hostnames in the sampled slice, so IP-literal URL detection relies on an explicit "
            "heuristic policy floor in addition to the trained ML model."
        ),
        (
            "Abused shared platforms (e.g., cloud storage, shorteners, free hosting) present in "
            "the full phishing corpus are excluded from the benign pool by registrable domain, "
            "meaning lexical-only Day 1 features cannot separate benign vs. malicious pages on "
            "the same shared host."
        ),
    ]

    stats = DatasetStats(
        collection_date_utc=collection_date,
        random_seed=seed,
        sources={
            "openphish": {
                "url": OPENPHISH_FEED_URL,
                "raw_lines": len(openphish_lines),
                "valid_unique": len(openphish_clean),
                "description": "OpenPhish community feed of active phishing URLs",
            },
            "phishing_database": {
                "url": PHISHING_DB_URL,
                "raw_lines": len(phishdb_lines),
                "valid_unique": len(phishdb_clean),
                "description": "Phishing.Database active phishing URL archive",
            },
            "tranco_top_1m": {
                "url": TRANCO_TOP_1M_ZIP_URL,
                "pool_inspected": len(tranco_urls),
                "sampled": len(tranco_clean),
                "description": "Tranco Top-1M research-oriented benign domain ranking",
            },
            "wikipedia_extlinks": {
                "url": WIKIPEDIA_API_URL,
                "raw_lines": len(wiki_raw),
                "sampled": len(wiki_clean),
                "description": "Real-world external reference URLs from random English Wikipedia articles",
            },
            "dev_and_academic_apis": {
                "url": f"{HACKERNEWS_TOP_URL}, {STACKEXCHANGE_API_URL}, {ARXIV_API_URL}",
                "raw_lines": len(hn_raw),
                "sampled": len(hn_clean),
                "description": "Developer, Q&A, business, and academic URLs from Hacker News, StackExchange, and arXiv",
            },
            "public_sitemaps": {
                "url": ", ".join(u for _, u in PUBLIC_BENIGN_SITEMAPS),
                "raw_lines": len(sitemaps_raw),
                "sampled": len(sitemaps_clean),
                "description": "Official XML sitemaps from public documentation, developer, and business websites",
            },
        },
        phishing_raw_total=len(openphish_lines) + len(phishdb_lines),
        phishing_malformed_or_invalid=op_malformed + pdb_malformed,
        phishing_duplicates_removed=op_dups + pdb_dups + cross_feed_dups,
        phishing_valid_unique=len(all_phish),
        phishing_sampled=len(phish_sample),
        benign_raw_pool=len(tranco_urls) + len(tranco_www_urls) + len(wiki_raw) + len(hn_raw) + len(sitemaps_raw),
        benign_malformed_or_invalid=sm_mal + hn_mal + wk_mal + obs_mal + twww_mal + tr_mal,
        benign_duplicates_removed=sm_dup + hn_dup + wk_dup + obs_dup + twww_dup + tr_dup,
        benign_overlap_removed=sm_ov + hn_ov + wk_ov + obs_ov + twww_ov + tr_ov,
        benign_sampled=len(benign_sample),
        benign_with_deep_paths=benign_deep_paths,
        benign_with_query_params=benign_query_params,
        train_rows=len(train_df),
        test_rows=len(test_df),
        train_phishing=int((train_df["label"] == 1).sum()),
        train_benign=int((train_df["label"] == 0).sum()),
        test_phishing=int((test_df["label"] == 1).sum()),
        test_benign=int((test_df["label"] == 0).sum()),
        unique_train_groups=len(train_groups),
        unique_test_groups=len(test_groups),
        group_overlap_count=group_overlap,
        limitations=limitations,
    )

    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.write_text(json.dumps(asdict(stats), indent=2), encoding="utf-8")
    logger.info(
        "Dataset prepared: train=%d (phish=%d, benign=%d), test=%d (phish=%d, benign=%d), "
        "benign_deep_paths=%d, benign_query_params=%d",
        stats.train_rows,
        stats.train_phishing,
        stats.train_benign,
        stats.test_rows,
        stats.test_phishing,
        stats.test_benign,
        stats.benign_with_deep_paths,
        stats.benign_with_query_params,
    )
    return stats


def augment_train_with_root_variants(
    *,
    processed_dir: Path = PROCESSED_DATASETS_DIR,
    raw_dir: Path = RAW_DATASETS_DIR,
    max_tranco_www: int = 800,
    max_observed_roots: int = 400,
    max_dotted_docs: int = 250,
    seed: int = RANDOM_SEED,
) -> dict[str, int]:
    """Balance train.csv with www./subdomain homepages and dotted docs while keeping test.csv untouched."""
    train_path = processed_dir / "train.csv"
    test_path = processed_dir / "test.csv"
    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)

    test_groups = set(test_df["group"].astype(str))
    # Remove any prior augmentation rows so repeated calls remain idempotent.
    base_train = train_df[
        ~train_df["source"].isin(
            ["tranco_www_root", "observed_benign_root", "sphinx_dotted_docs", "phishing_db_balance"]
        )
    ].copy()
    seen_urls = set(base_train["url"].astype(str)) | set(test_df["url"].astype(str))

    benign_extra: list[dict[str, object]] = []
    tranco_benign = base_train[
        (base_train["label"] == 0) & (base_train["source"] == "tranco_top_1m")
    ]
    www_count = 0
    for _, row in tranco_benign.iterrows():
        url_str = str(row["url"])
        host_str = str(row["hostname"]).lower()
        if not url_str.startswith("https://") or host_str.startswith("www."):
            continue
        norm = validate_and_normalize_url(f"https://www.{url_str[len('https://'):]}")
        grp = _registrable_domain_group(norm.hostname, norm.is_ip_hostname)
        if grp in test_groups or grp in EXCLUDED_EVAL_GROUPS or norm.normalized_url in seen_urls:
            continue
        seen_urls.add(norm.normalized_url)
        rec: dict[str, object] = {
            "url": norm.normalized_url,
            "hostname": norm.hostname,
            "group": grp,
            "label": 0,
            "source": "tranco_www_root",
        }
        rec.update(extract_features_from_normalized(norm).features)
        benign_extra.append(rec)
        www_count += 1
        if www_count >= max_tranco_www:
            break

    observed_sub = base_train[
        (base_train["label"] == 0)
        & (
            base_train["source"].isin(
                ["public_sitemaps", "dev_and_academic_apis", "wikipedia_extlinks"]
            )
        )
    ]
    obs_count = 0
    for host in observed_sub["hostname"].drop_duplicates():
        host_str = str(host)
        if host_str.count(".") < 2:
            continue
        try:
            norm = validate_and_normalize_url(f"https://{host_str}/")
        except URLValidationError:
            continue
        grp = _registrable_domain_group(norm.hostname, norm.is_ip_hostname)
        if grp in test_groups or grp in EXCLUDED_EVAL_GROUPS or norm.normalized_url in seen_urls:
            continue
        seen_urls.add(norm.normalized_url)
        rec = {
            "url": norm.normalized_url,
            "hostname": norm.hostname,
            "group": grp,
            "label": 0,
            "source": "observed_benign_root",
        }
        rec.update(extract_features_from_normalized(norm).features)
        benign_extra.append(rec)
        obs_count += 1
        if obs_count >= max_observed_roots:
            break

    # Include verified dotted technical/reference HTTPS URLs (e.g. Sphinx/Wikipedia links)
    # so clean deep `.html` module documentation paths are not underrepresented.
    doc_candidates: list[str] = []
    sphinx_path = raw_dir / "sphinx_sitemaps_urls.txt"
    if sphinx_path.exists():
        doc_candidates.extend(
            sphinx_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        )
    wiki_path = raw_dir / "wikipedia_extlinks.txt"
    if wiki_path.exists():
        doc_candidates.extend(
            wiki_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        )
    doc_rng = random.Random(seed + 1)
    doc_rng.shuffle(doc_candidates)
    doc_count = 0
    domain_doc_counts: dict[str, int] = {}
    for raw in doc_candidates:
        candidate = raw.strip()
        if not candidate or candidate.startswith("#"):
            continue
        try:
            norm = validate_and_normalize_url(candidate)
        except URLValidationError:
            continue
        if not norm.normalized_url.startswith("https://"):
            continue
        if "archive.org" in norm.hostname or norm.normalized_url.count(".") < 4:
            continue
        if len(norm.path) <= 1:
            continue
        grp = _registrable_domain_group(norm.hostname, norm.is_ip_hostname)
        if grp in test_groups or grp in EXCLUDED_EVAL_GROUPS or norm.normalized_url in seen_urls:
            continue
        if domain_doc_counts.get(grp, 0) >= 100:
            continue
        feats = extract_features_from_normalized(norm).features
        if feats["suspicious_keyword_count"] > 0 or feats["brand_impersonation_host"] > 0:
            continue
        seen_urls.add(norm.normalized_url)
        domain_doc_counts[grp] = domain_doc_counts.get(grp, 0) + 1
        rec = {
            "url": norm.normalized_url,
            "hostname": norm.hostname,
            "group": grp,
            "label": 0,
            "source": "sphinx_dotted_docs",
        }
        rec.update(feats)
        benign_extra.append(rec)
        doc_count += 1
        if doc_count >= max_dotted_docs:
            break

    benign_groups = set(base_train[base_train["label"] == 0]["group"].astype(str)) | {
        str(r["group"]) for r in benign_extra
    }
    phish_lines = (raw_dir / "phishing_db_active.txt").read_text(
        encoding="utf-8", errors="ignore"
    ).splitlines()
    rng = random.Random(seed)
    rng.shuffle(phish_lines)

    phish_extra: list[dict[str, object]] = []
    for raw in phish_lines:
        candidate = raw.strip()
        if not candidate or candidate.startswith("#"):
            continue
        try:
            norm = validate_and_normalize_url(candidate)
        except URLValidationError:
            continue
        grp = _registrable_domain_group(norm.hostname, norm.is_ip_hostname)
        if (
            grp in test_groups
            or grp in EXCLUDED_EVAL_GROUPS
            or grp in benign_groups
            or norm.normalized_url in seen_urls
        ):
            continue
        seen_urls.add(norm.normalized_url)
        rec = {
            "url": norm.normalized_url,
            "hostname": norm.hostname,
            "group": grp,
            "label": 1,
            "source": "phishing_db_balance",
        }
        rec.update(extract_features_from_normalized(norm).features)
        phish_extra.append(rec)
        if len(phish_extra) >= len(benign_extra):
            break

    augmented_train = pd.concat(
        [base_train, pd.DataFrame(benign_extra + phish_extra)], ignore_index=True
    )
    assert len(set(augmented_train["group"].astype(str)) & test_groups) == 0
    augmented_train.to_csv(train_path, index=False)
    return {
        "train_rows": int(len(augmented_train)),
        "benign_added": int(len(benign_extra)),
        "phishing_added": int(len(phish_extra)),
        "test_rows_untouched": int(len(test_df)),
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    prepare_dataset(download=True)
