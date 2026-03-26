---
name: x-following-feed
description: Use this skill when the user wants to check their X.com (Twitter) following timeline, see recent tweets from people they follow, view X.com home feed, or asks about what their X/Twitter follows have posted recently. Trigger on mentions of "x.com 关注动态", "Twitter following 最新", "推特关注的人发了什么", "x.com home feed", "following timeline", "x.com 最近推文", or any request to fetch/read/check posts from X.com following list. Also trigger when the user mentions checking social media feeds from X or Twitter specifically.
---

# X.com Following Feed

Fetch recent tweets from your X.com (Twitter) Following Timeline by extracting browser cookies locally and calling X's API.

## How it works

The skill uses a single Python script that:
1. Extracts x.com cookies from your local Chromium browser (Chrome, Arc, Edge, etc.)
2. Calls X's GraphQL API with those cookies to fetch your Following Timeline
3. Filters tweets by time (default: last 3 hours) and limits results (default: 10)
4. Outputs formatted text or JSON

## Prerequisites

- Must be logged into x.com in a Chromium-based browser (Chrome, Arc, Edge, Brave)
- The `cryptography` Python package must be installed (for cookie decryption)
- Network access to x.com

## Usage

Run the script directly from this skill's directory:

```bash
SCRIPT_DIR="<base-dir>/scripts"

# Install dependency (one-time)
pip3 install cryptography 2>/dev/null

# Default: last 3 hours, 10 tweets
python3 "$SCRIPT_DIR/x_feed.py"

# Custom time range and limit
python3 "$SCRIPT_DIR/x_feed.py" --hours 6 --limit 20

# Specify browser explicitly
python3 "$SCRIPT_DIR/x_feed.py" --browser arc

# JSON output (for programmatic use)
python3 "$SCRIPT_DIR/x_feed.py" --json
```

Where `<base-dir>` is the base directory for this skill returned by the system.

## Output format

Text mode (default):
```
=== 最近 3 小时内的 Following Timeline (5 条) ===

[1] @elonmusk (Elon Musk)
    时间: 2026-03-26 18:00:00
    内容: Just landed Starship for the 10th time...
    互动: 1234 回复 | 5678 转推 | 9012 喜欢 | 1000000 浏览
    链接: https://x.com/elonmusk/status/1234567890
```

JSON mode (`--json`):
```json
[
  {
    "screen_name": "elonmusk",
    "name": "Elon Musk",
    "text": "Just landed Starship...",
    "created_at": "2026-03-26T18:00:00+08:00",
    "tweet_id": "1234567890",
    "url": "https://x.com/elonmusk/status/1234567890",
    "retweet_count": 5678,
    "favorite_count": 9012,
    "reply_count": 1234,
    "views": "1000000"
  }
]
```

## Troubleshooting

- **"未能从任何浏览器提取到 Cookie"**: Make sure you're logged into x.com in Chrome/Arc/Edge. Try closing and reopening the browser.
- **HTTP 429**: Rate limited by X. Wait a few minutes before retrying.
- **HTTP 401/403**: Your session may have expired. Log into x.com again in your browser.
- **Keychain prompt**: On first run, macOS may ask you to allow terminal access to Keychain. Click "Allow" or "Always Allow".
