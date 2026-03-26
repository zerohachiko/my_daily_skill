#!/usr/bin/env python3
"""
x_feed.py - 从本地浏览器提取 x.com Cookie，获取 Following Timeline 最近的推文。

设计思路参考 byte-cli:
  1. 从 Chromium 浏览器的 SQLite Cookie DB 提取 x.com 的登录态
  2. 使用提取到的 Cookie + csrf token 构造认证请求
  3. 调用 X/Twitter 的内部 GraphQL API 获取 Following Timeline
  4. 按时间过滤并格式化输出

用法:
  python x_feed.py [--hours 3] [--limit 10] [--browser chrome]
"""

import argparse
import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta
from pathlib import Path


# ============================================================
# 第一层: Cookie 提取 (参考 byte-cli _chromium.py)
# ============================================================

CHROMIUM_BROWSERS = {
    "chrome": {
        "name": "Chrome",
        "data_dir": "Google/Chrome",
        "keychain_account": "Chrome",
    },
    "arc": {
        "name": "Arc",
        "data_dir": "Arc/User Data",
        "keychain_account": "Arc",
    },
    "edge": {
        "name": "Edge",
        "data_dir": "Microsoft Edge",
        "keychain_account": "Microsoft Edge",
    },
    "brave": {
        "name": "Brave",
        "data_dir": "BraveSoftware/Brave-Browser",
        "keychain_account": "Brave",
    },
    "chromium": {
        "name": "Chromium",
        "data_dir": "Chromium",
        "keychain_account": "Chromium",
    },
}

BROWSER_ORDER = ["chrome", "arc", "edge", "brave", "chromium"]


def _get_domain_variants(domain: str) -> list[str]:
    variants = [domain, f".{domain}"]
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        variants.append(f".{parent}")
    return variants


def _get_encryption_key(browser: str) -> bytes:
    config = CHROMIUM_BROWSERS[browser]
    try:
        result = subprocess.run(
            [
                "security", "find-generic-password", "-w",
                "-s", f"{config['keychain_account']} Safe Storage",
                "-a", config["keychain_account"],
            ],
            capture_output=True, text=True, check=True,
        )
        passphrase = result.stdout.strip()
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"无法从 Keychain 获取 {config['name']} 加密密钥: {e.stderr.strip()}") from e

    return hashlib.pbkdf2_hmac("sha1", passphrase.encode("utf-8"), b"saltysalt", 1003, dklen=16)


def _remove_pkcs7_padding(data: bytes) -> bytes:
    if not data:
        return data
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        return data
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        return data
    return data[:-pad_len]


def _decrypt_cookie(encrypted_value: bytes, key: bytes, host_key: str = "", has_domain_hash: bool = False) -> str:
    if not encrypted_value:
        return ""

    if not encrypted_value[:3] == b"v10":
        try:
            return encrypted_value.decode("utf-8")
        except UnicodeDecodeError:
            return ""

    encrypted_value = encrypted_value[3:]

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    iv = b" " * 16
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()

    try:
        decrypted = decryptor.update(encrypted_value) + decryptor.finalize()
        decrypted = _remove_pkcs7_padding(decrypted)
        if has_domain_hash and len(decrypted) >= 32:
            decrypted = decrypted[32:]
        return decrypted.decode("utf-8")
    except Exception:
        return ""


def _get_cookies_paths(browser: str) -> list[Path]:
    config = CHROMIUM_BROWSERS[browser]
    if sys.platform != "darwin":
        return []
    browser_dir = Path.home() / "Library" / "Application Support" / config["data_dir"]
    if not browser_dir.exists():
        return []

    paths = []
    for profile_dir in browser_dir.iterdir():
        if not profile_dir.is_dir():
            continue
        cookies_path = profile_dir / "Cookies"
        if cookies_path.exists():
            paths.append(cookies_path)

    paths.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return paths


def _extract_cookies_from_db(cookies_path: Path, domain: str, browser: str) -> dict[str, str]:
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        shutil.copy2(cookies_path, tmp_path)
        key = _get_encryption_key(browser)
        domain_variants = _get_domain_variants(domain)

        cookies: dict[str, str] = {}
        conn = sqlite3.connect(str(tmp_path))
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        try:
            meta_version = 0
            try:
                cursor = conn.execute('SELECT value FROM meta WHERE key = "version"')
                row = cursor.fetchone()
                meta_version = int(row[0]) if row else 0
            except Exception:
                pass
            has_domain_hash = meta_version >= 24

            placeholders = ", ".join("?" for _ in domain_variants)
            try:
                cursor = conn.execute(
                    f"SELECT host_key, name, encrypted_value FROM cookies "
                    f"WHERE host_key IN ({placeholders}) "
                    f"ORDER BY has_cross_site_ancestor DESC, creation_utc ASC",
                    domain_variants,
                )
            except sqlite3.OperationalError:
                cursor = conn.execute(
                    f"SELECT host_key, name, encrypted_value FROM cookies "
                    f"WHERE host_key IN ({placeholders}) "
                    f"ORDER BY creation_utc ASC",
                    domain_variants,
                )
            for host_key, name, encrypted_value in cursor.fetchall():
                value = _decrypt_cookie(encrypted_value, key, host_key=host_key, has_domain_hash=has_domain_hash)
                if value:
                    cookies[name] = value
        finally:
            conn.close()

        return cookies
    finally:
        tmp_path.unlink(missing_ok=True)


def extract_x_cookies(browser: str | None = None) -> dict[str, str]:
    browsers = [browser] if browser else BROWSER_ORDER
    for b in browsers:
        if b not in CHROMIUM_BROWSERS:
            continue
        try:
            all_paths = _get_cookies_paths(b)
            for cookies_path in all_paths:
                try:
                    cookies = _extract_cookies_from_db(cookies_path, "x.com", b)
                    if cookies and "ct0" in cookies:
                        print(f"[info] 从 {CHROMIUM_BROWSERS[b]['name']} 提取到 x.com Cookie ({len(cookies)} 个)", file=sys.stderr)
                        return cookies
                except RuntimeError:
                    continue
        except RuntimeError:
            continue

    raise RuntimeError(
        "未能从任何浏览器提取到 x.com 的 Cookie。\n"
        "请确保:\n"
        "  1. 已在 Chrome (或其他 Chromium 浏览器) 中登录 x.com\n"
        "  2. 浏览器未处于隐私模式\n"
        "  3. 已授权终端访问 Keychain (首次使用时会弹出授权窗口)"
    )


# ============================================================
# 第二层: X/Twitter API 调用
# ============================================================

BEARER_TOKEN = "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"


def _build_auth_headers(cookies: dict[str, str]) -> dict[str, str]:
    ct0 = cookies.get("ct0", "")
    if not ct0:
        raise RuntimeError("Cookie 中缺少 ct0 (CSRF token)，请重新登录 x.com")

    auth_token = cookies.get("auth_token", "")
    if not auth_token:
        raise RuntimeError("Cookie 中缺少 auth_token，请重新登录 x.com")

    cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())

    return {
        "Authorization": f"Bearer {BEARER_TOKEN}",
        "X-Csrf-Token": ct0,
        "Cookie": cookie_str,
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "X-Twitter-Active-User": "yes",
        "X-Twitter-Auth-Type": "OAuth2Session",
        "X-Twitter-Client-Language": "en",
        "Referer": "https://x.com/home",
    }


def _http_get(url: str, headers: dict[str, str]) -> dict:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"X API 请求失败 (HTTP {e.code}): {body}") from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"网络请求失败: {e.reason}") from e


def _discover_graphql_query_id(cookies: dict[str, str]) -> str | None:
    import re
    headers = _build_auth_headers(cookies)
    headers_simple = {
        "User-Agent": headers["User-Agent"],
        "Cookie": headers["Cookie"],
    }

    try:
        req = urllib.request.Request("https://x.com/home", headers=headers_simple)
        with urllib.request.urlopen(req, timeout=15) as resp:
            html = resp.read().decode("utf-8", errors="replace")

        js_urls = re.findall(r'src="(https://abs\.twimg\.com/responsive-web/client-web[^"]*\.js)"', html)
        if not js_urls:
            js_urls = re.findall(r'src="(https://[^"]*client-web[^"]*\.js)"', html)

        for js_url in js_urls[-5:]:
            try:
                req = urllib.request.Request(js_url, headers={"User-Agent": headers["User-Agent"]})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    js_content = resp.read().decode("utf-8", errors="replace")

                patterns = [
                    r'queryId:"([A-Za-z0-9_-]+)",operationName:"HomeLatestTimeline"',
                    r'"HomeLatestTimeline"[^}]*queryId:"([A-Za-z0-9_-]+)"',
                    r'operationName:"HomeLatestTimeline"[^}]*queryId:"([A-Za-z0-9_-]+)"',
                ]
                for pattern in patterns:
                    match = re.search(pattern, js_content)
                    if match:
                        return match.group(1)
            except Exception:
                continue
    except Exception:
        pass
    return None


def fetch_following_timeline(cookies: dict[str, str], count: int = 40) -> dict:
    import urllib.parse
    headers = _build_auth_headers(cookies)

    print("[info] 尝试动态获取 GraphQL Query ID...", file=sys.stderr)
    query_id = _discover_graphql_query_id(cookies)

    if not query_id:
        print("[info] 无法动态获取 Query ID，尝试已知 ID...", file=sys.stderr)

    known_ids = [
        query_id,
        "zhX91JE87mWvfprhYE97DQ",
        "HJFjzBgCs16TqxewQOeLNg",
        "DiTkXJgLqBBxCs7zaYsbtA",
        "W4Tpu1uueTGK53paUgxF0Q",
    ]
    known_ids = [qid for qid in known_ids if qid]

    features = {
        "rweb_tipjar_consumption_enabled": True,
        "responsive_web_graphql_exclude_directive_enabled": True,
        "verified_phone_label_enabled": False,
        "creator_subscriptions_tweet_preview_api_enabled": True,
        "responsive_web_graphql_timeline_navigation_enabled": True,
        "responsive_web_graphql_skip_user_profile_image_extensions_enabled": False,
        "communities_web_enable_tweet_community_results_fetch": True,
        "c9s_tweet_anatomy_moderator_badge_enabled": True,
        "articles_preview_enabled": True,
        "responsive_web_edit_tweet_api_enabled": True,
        "graphql_is_translatable_rweb_tweet_is_translatable_enabled": True,
        "view_counts_everywhere_api_enabled": True,
        "longform_notetweets_consumption_enabled": True,
        "responsive_web_twitter_article_tweet_consumption_enabled": True,
        "tweet_awards_web_tipping_enabled": False,
        "creator_subscriptions_quote_tweet_preview_enabled": False,
        "freedom_of_speech_not_reach_fetch_enabled": True,
        "standardized_nudges_misinfo": True,
        "tweet_with_visibility_results_prefer_gql_limited_actions_policy_enabled": True,
        "rweb_video_timestamps_enabled": True,
        "longform_notetweets_rich_text_read_enabled": True,
        "longform_notetweets_inline_media_enabled": True,
        "responsive_web_enhance_cards_enabled": False,
    }

    variables = json.dumps({
        "count": count,
        "includePromotedContent": False,
        "latestControlAvailable": True,
    })
    features_str = json.dumps(features)
    params = urllib.parse.urlencode({
        "variables": variables,
        "features": features_str,
    })

    last_error = None
    for qid in known_ids:
        url = f"https://x.com/i/api/graphql/{qid}/HomeLatestTimeline?{params}"
        try:
            data = _http_get(url, headers)
            if "data" in data:
                print(f"[info] 使用 Query ID: {qid}", file=sys.stderr)
                return data
        except RuntimeError as e:
            last_error = e
            continue

    print("[info] GraphQL API 均失败，回退到 v1.1 REST API...", file=sys.stderr)
    return _fetch_v1_timeline(headers, count)


def _fetch_v1_timeline(headers: dict[str, str], count: int) -> dict:
    import urllib.parse
    params = urllib.parse.urlencode({
        "include_profile_interstitial_type": "1",
        "include_blocking": "1",
        "include_blocked_by": "1",
        "include_followed_by": "1",
        "include_want_retweets": "1",
        "include_mute_edge": "1",
        "include_can_dm": "1",
        "include_can_media_tag": "1",
        "include_ext_is_blue_verified": "1",
        "include_ext_verified_type": "1",
        "include_ext_profile_image_shape": "1",
        "skip_status": "1",
        "cards_platform": "Web-12",
        "include_cards": "1",
        "include_ext_alt_text": "true",
        "include_ext_limited_action_results": "true",
        "include_quote_count": "true",
        "include_reply_count": "1",
        "tweet_mode": "extended",
        "include_ext_views": "true",
        "include_entities": "true",
        "include_user_entities": "true",
        "include_ext_media_color": "true",
        "include_ext_media_availability": "true",
        "include_ext_sensitive_media_warning": "true",
        "include_ext_trusted_friends_metadata": "true",
        "send_error_codes": "true",
        "simple_quoted_tweet": "true",
        "count": str(count),
        "requestContext": "launch",
        "ext": "mediaStats,highlightedLabel,hasNftAvatar,voiceInfo,birdwatchPivot,superFollowMetadata,unmentionInfo,editControl",
    })
    url = f"https://x.com/i/api/2/timeline/home.json?{params}"

    data = _http_get(url, headers)
    return _convert_v1_to_graphql_format(data)


def _convert_v1_to_graphql_format(v1_data: dict) -> dict:
    entries = []

    tweets = v1_data.get("globalObjects", {}).get("tweets", {})
    users = v1_data.get("globalObjects", {}).get("users", {})

    timeline_entries = []
    for instruction in v1_data.get("timeline", {}).get("instructions", []):
        if "addEntries" in instruction:
            timeline_entries = instruction["addEntries"]["entries"]
            break

    for entry in timeline_entries:
        entry_id = entry.get("entryId", "")
        if not entry_id.startswith("tweet-"):
            continue

        tweet_id = entry_id.replace("tweet-", "")
        tweet = tweets.get(tweet_id, {})
        if not tweet:
            continue

        user_id = str(tweet.get("user_id_str", ""))
        user = users.get(user_id, {})

        entries.append({
            "content": {
                "entryType": "TimelineTimelineItem",
                "itemContent": {
                    "itemType": "TimelineTweet",
                    "tweet_results": {
                        "result": {
                            "__typename": "Tweet",
                            "core": {
                                "user_results": {
                                    "result": {
                                        "legacy": {
                                            "screen_name": user.get("screen_name", ""),
                                            "name": user.get("name", ""),
                                        }
                                    }
                                }
                            },
                            "legacy": {
                                "created_at": tweet.get("created_at", ""),
                                "full_text": tweet.get("full_text", ""),
                                "id_str": tweet.get("id_str", tweet_id),
                                "retweet_count": tweet.get("retweet_count", 0),
                                "favorite_count": tweet.get("favorite_count", 0),
                                "reply_count": tweet.get("reply_count", 0),
                            },
                            "views": {"count": str(tweet.get("ext_views", {}).get("count", 0))},
                        }
                    }
                }
            }
        })

    return {
        "data": {
            "home": {
                "home_timeline_urt": {
                    "instructions": [
                        {"type": "TimelineAddEntries", "entries": entries}
                    ]
                }
            }
        }
    }


# ============================================================
# 第三层: 数据解析与格式化输出
# ============================================================

def _parse_twitter_time(time_str: str) -> datetime:
    return datetime.strptime(time_str, "%a %b %d %H:%M:%S %z %Y")


def _extract_tweet_text(result: dict) -> str:
    note_tweet = result.get("note_tweet", {}).get("note_tweet_results", {}).get("result", {})
    if note_tweet:
        return note_tweet.get("text", "")
    legacy = result.get("legacy", {})
    return legacy.get("full_text", "")


def parse_timeline(data: dict, hours: int, limit: int) -> list[dict]:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    tweets = []

    try:
        instructions = data["data"]["home"]["home_timeline_urt"]["instructions"]
    except (KeyError, TypeError):
        return []

    for instruction in instructions:
        if instruction.get("type") != "TimelineAddEntries":
            continue
        entries = instruction.get("entries", [])
        for entry in entries:
            content = entry.get("content", {})
            if content.get("entryType") != "TimelineTimelineItem":
                continue

            item_content = content.get("itemContent", {})
            if item_content.get("itemType") != "TimelineTweet":
                continue

            tweet_results = item_content.get("tweet_results", {}).get("result", {})

            if tweet_results.get("__typename") == "TweetWithVisibilityResults":
                tweet_results = tweet_results.get("tweet", {})

            if not tweet_results or tweet_results.get("__typename") not in ("Tweet", None):
                continue

            user_result = tweet_results.get("core", {}).get("user_results", {}).get("result", {})
            user_core = user_result.get("core", {})
            user_legacy = user_result.get("legacy", {})
            tweet_legacy = tweet_results.get("legacy", {})

            created_at_str = tweet_legacy.get("created_at", "")
            if not created_at_str:
                continue

            try:
                created_at = _parse_twitter_time(created_at_str)
            except ValueError:
                continue

            if created_at < cutoff:
                continue

            text = _extract_tweet_text(tweet_results)
            screen_name = user_core.get("screen_name", "") or user_legacy.get("screen_name", "unknown")
            name = user_core.get("name", "") or user_legacy.get("name", "")
            tweet_id = tweet_legacy.get("id_str", "")

            retweet_count = tweet_legacy.get("retweet_count", 0)
            favorite_count = tweet_legacy.get("favorite_count", 0)
            reply_count = tweet_legacy.get("reply_count", 0)
            views = tweet_results.get("views", {}).get("count", "0")

            tweets.append({
                "screen_name": screen_name,
                "name": name,
                "text": text,
                "created_at": created_at,
                "tweet_id": tweet_id,
                "retweet_count": retweet_count,
                "favorite_count": favorite_count,
                "reply_count": reply_count,
                "views": views,
            })

    tweets.sort(key=lambda t: t["created_at"], reverse=True)
    return tweets[:limit]


def format_output(tweets: list[dict], hours: int) -> str:
    if not tweets:
        return f"最近 {hours} 小时内没有新的推文。"

    lines = [f"=== 最近 {hours} 小时内的 Following Timeline ({len(tweets)} 条) ===\n"]

    for i, t in enumerate(tweets, 1):
        local_time = t["created_at"].astimezone()
        time_str = local_time.strftime("%Y-%m-%d %H:%M:%S")

        lines.append(f"[{i}] @{t['screen_name']} ({t['name']})")
        lines.append(f"    时间: {time_str}")
        lines.append(f"    内容: {t['text'][:280]}")
        if len(t['text']) > 280:
            lines.append(f"          ...({len(t['text'])} 字)")
        lines.append(f"    互动: {t['reply_count']} 回复 | {t['retweet_count']} 转推 | {t['favorite_count']} 喜欢 | {t['views']} 浏览")
        if t["tweet_id"]:
            lines.append(f"    链接: https://x.com/{t['screen_name']}/status/{t['tweet_id']}")
        lines.append("")

    return "\n".join(lines)


def format_json(tweets: list[dict]) -> str:
    output = []
    for t in tweets:
        output.append({
            "screen_name": t["screen_name"],
            "name": t["name"],
            "text": t["text"],
            "created_at": t["created_at"].isoformat(),
            "tweet_id": t["tweet_id"],
            "url": f"https://x.com/{t['screen_name']}/status/{t['tweet_id']}",
            "retweet_count": t["retweet_count"],
            "favorite_count": t["favorite_count"],
            "reply_count": t["reply_count"],
            "views": t["views"],
        })
    return json.dumps(output, ensure_ascii=False, indent=2)


# ============================================================
# CLI 入口
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="获取 x.com Following Timeline 最近的推文",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python x_feed.py                          # 最近 3 小时, 10 条
  python x_feed.py --hours 6 --limit 20     # 最近 6 小时, 20 条
  python x_feed.py --browser arc --json     # 用 Arc 浏览器, JSON 输出
        """,
    )
    parser.add_argument("--hours", type=int, default=3, help="时间范围 (小时), 默认 3")
    parser.add_argument("--limit", type=int, default=10, help="最多显示条数, 默认 10")
    parser.add_argument("--browser", type=str, default=None, help="指定浏览器 (chrome/arc/edge/brave)")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    parser.add_argument("--version", action="version", version="x-feed 1.0.0")
    args = parser.parse_args()

    try:
        print("[1/3] 从浏览器提取 x.com Cookie...", file=sys.stderr)
        cookies = extract_x_cookies(args.browser)

        print("[2/3] 请求 X Following Timeline...", file=sys.stderr)
        fetch_count = max(args.limit * 2, 40)
        data = fetch_following_timeline(cookies, count=fetch_count)

        print("[3/3] 解析并过滤推文...", file=sys.stderr)
        tweets = parse_timeline(data, args.hours, args.limit)

        if args.json:
            print(format_json(tweets))
        else:
            print(format_output(tweets, args.hours))

    except RuntimeError as e:
        print(f"\n错误: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n已取消", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
