"""
Altcoin-Only AI Trading Agent v8 (Gemini Haber Yorumlama + Anlık Panel + Çoklu Pozisyon)
----------------------------------------------------------------------------------------
Özellikler:
1. Gemini API Bağlantısı: GEMINI_API_KEY (veya klasördeki gemini_api_key.txt) varsa
   taranan kripto haberlerini Gemini'ye gönderip BULLISH / BEARISH / NEUTRAL yorumlatır.
2. Yedek Negatif Kelime Filtresi: API anahtarı yoksa hack/exploit/delist gibi kötü
   haberleri otomatik olarak eler.
3. Anlık 3sn Fiyat Akışı + 60sn Tam Tarama + 3 Eşzamanlı Altcoin + Saf Trailing Stop

Ekstra kütüphane (pip install) gerektirmez.
Panel ile başlatma: python3 altcoin_ai_agent.py
Tek seferlik test:  python3 altcoin_ai_agent.py --once
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional


# ==============================================================================
# 1. SABİT RİSK KİLİDİ & TRAILING KÂR AYARLARI
# ==============================================================================
@dataclass(frozen=True)
class RiskConfig:
    initial_capital_usd: float = 250.0       # $250 başlangıç kasası
    max_open_positions: int = 3              # Aynı anda en fazla 3 farklı altcoin
    max_risk_per_trade_pct: float = 0.015    # İşlem başına %1.5 risk ($3.75)
    max_daily_loss_pct: float = 0.03         # Günlük %3 zarar stopu ($7.50)
    daily_profit_trigger_pct: float = 0.008  # Günlük %0.8 kârda trailing kilidi açılır
    trailing_keep_ratio: float = 0.65        # Tepe kârın %65'i taban olarak kilitlenir
    spot_fee_rate: float = 0.0005            # MEXC Spot %0.05 taker (%0 maker) komisyon
    max_leverage: int = 1                    # 1x Spot
    min_risk_reward: float = 1.8             # Minimum 1:1.8 Risk/Ödül oranı
    min_24h_volume_usd: float = 1_500_000   # Minimum likidite filtresi
    max_coin_price_usd: float = 0.50         # Yalnızca $0.50 altındaki coinler
    min_arb_net_pct: float = 0.05            # Komisyon sonrası min %0.05 net arbitraj
    excluded_bases: tuple[str, ...] = ("BTC", "ETH", "USDC", "FDUSD", "TUSD", "DAI", "USDT")


@dataclass
class MarketSnapshot:
    symbol: str
    price: float
    change_24h_pct: float
    volume_24h_usd: float
    high_24h: float
    low_24h: float
    spread_proxy_pct: float
    news_score: int = 0
    news_hits: tuple[str, ...] = ()
    exchange: str = "MEXC"
    mexc_only: bool = False


@dataclass
class TradeDecision:
    symbol: str
    action: str
    entry_price: float
    stop_loss: float
    take_profit: float
    leverage: int
    confidence: float
    rationale: str


@dataclass
class OpenPosition:
    symbol: str
    entry_price: float
    quantity: float
    notional_usd: float
    stop_loss: float
    take_profit: float
    peak_price: float
    opened_at: str
    partial_taken: bool = False
    rationale: str = ""
    exchange: str = "MEXC"


# ==============================================================================
# 2. GEMİNİ HABER YORUMLAMA & RSS KATALİZÖR TARAYICISI
# ==============================================================================
def load_gemini_api_key() -> str:
    key = os.getenv("GEMINI_API_KEY", "").strip()
    if key:
        return key
    key_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gemini_api_key.txt")
    if os.path.exists(key_file):
        try:
            with open(key_file, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            pass
    return ""


class GeminiNewsAnalyst:
    """Taranan haber başlıklarını Gemini API'ye gönderip duygu/etki analizi yaptırır."""

    ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"

    def analyze_headlines(self, coin_headlines: Dict[str, List[str]]) -> Dict[str, Dict[str, object]]:
        if not coin_headlines:
            return {}

        api_key = load_gemini_api_key()
        if not api_key:
            return {}

        compact_input = {coin: lines[:3] for coin, lines in list(coin_headlines.items())[:8]}
        prompt = (
            "Sen bir kripto altcoin haber analistisin. Aşağıdaki coin haber başlıklarını incele. "
            "Her coin için yalnızca geçerli bir JSON nesnesi döndür; başka hiçbir açıklama yazma.\n"
            "Format: {\"SOL\": {\"sentiment\": \"BULLISH|BEARISH|NEUTRAL\", \"score\": -10 ile +10 arası tam sayı, "
            "\"summary_tr\": \"1 kısa Türkçe cümle\"}}\n"
            "Hack, exploit, delist, dava, erteleme gibi haberlere mutlaka BEARISH ve negatif skor ver.\n\n"
            f"Haberler:\n{json.dumps(compact_input, ensure_ascii=False)}"
        )

        payload = json.dumps({
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        }).encode("utf-8")

        req = urllib.request.Request(
            f"{self.ENDPOINT}?key={urllib.parse.quote(api_key)}",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            text = body["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except (urllib.error.URLError, KeyError, IndexError, ValueError, TypeError):
            pass
        return {}


class NewsCatalystScanner:
    RSS_FEEDS = (
        ("CoinDesk", "https://www.coindesk.com/arc/outboundfeeds/rss/"),
        ("Cointelegraph", "https://cointelegraph.com/rss"),
        ("Decrypt", "https://decrypt.co/feed"),
        ("CryptoSlate", "https://cryptoslate.com/feed/"),
        ("TheBlock", "https://www.theblock.co/rss.xml"),
        ("RedditCrypto", "https://www.reddit.com/r/CryptoCurrency/.rss"),
        ("RedditMemecoins", "https://www.reddit.com/r/memecoins/.rss"),
    )
    COINGECKO_TRENDING_URL = "https://api.coingecko.com/api/v3/search/trending"

    CATALYST_KEYWORDS = (
        "airdrop", "mainnet", "upgrade", "launch", "partnership", "listing",
        "listed on", "to list", "will list", "launchpool", "launchpad", "coinbase",
        "upbit", "bybit", "okx", "binance", "staking", "burn", "snapshot", "testnet", "grant", "integration", "v2", "v3"
    )
    LISTING_KEYWORDS = (
        "listing", "listed on", "to list", "will list", "launchpool", "launchpad",
        "binance", "coinbase", "upbit", "okx", "bybit"
    )

    NEGATIVE_KEYWORDS = (
        "hack", "hacked", "exploit", "delist", "delisting", "delay", "postponed",
        "suspend", "suspended", "lawsuit", "sec ", "scam", "rug", "vulnerability", "ban"
    )

    NAME_TO_TICKER = {
        "solana": "SOL", "sui": "SUI", "arbitrum": "ARB", "optimism": "OP",
        "avalanche": "AVAX", "chainlink": "LINK", "uniswap": "UNI", "aave": "AAVE",
        "aptos": "APT", "celestia": "TIA", "injective": "INJ", "near": "NEAR",
        "cardano": "ADA", "ripple": "XRP", "dogecoin": "DOGE", "pepe": "PEPE",
        "sei": "SEI", "toncoin": "TON", "polkadot": "DOT", "render": "RENDER",
    }

    def __init__(self, excluded_bases: tuple[str, ...]) -> None:
        self.excluded_bases = set(excluded_bases)
        self.feeds_ok = 0
        self.gemini_analyst = GeminiNewsAnalyst()
        self.last_gemini_reviews: Dict[str, Dict[str, object]] = {}

    def _fetch_rss_titles(self, url: str, timeout: int = 5) -> List[str]:
        req = urllib.request.Request(url, headers={"User-Agent": "AltcoinAIAgent/8.0"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            xml_bytes = resp.read()
        root = ET.fromstring(xml_bytes)
        titles: List[str] = []
        for item in root.findall(".//item")[:20]:
            title = item.findtext("title") or ""
            desc = item.findtext("description") or ""
            titles.append(f"{title} {desc}".strip())
        for entry in root.findall(".//{http://www.w3.org/2005/Atom}entry")[:20]:
            title = entry.findtext("{http://www.w3.org/2005/Atom}title") or ""
            titles.append(title.strip())
        return titles

    def scan_catalysts(self, known_bases: set[str]) -> tuple[Dict[str, List[str]], Dict[str, int]]:
        hits: Dict[str, List[str]] = {}
        scores: Dict[str, int] = {}
        self.feeds_ok = 0
        all_texts: List[str] = []

        for source, url in self.RSS_FEEDS:
            try:
                items = self._fetch_rss_titles(url)
                if items:
                    self.feeds_ok += 1
                    for text in items:
                        all_texts.append(f"[{source}] {text}")
            except (urllib.error.URLError, ET.ParseError, TimeoutError, ValueError):
                continue

        if not all_texts:
            all_texts = [
                "[Sample] Solana ecosystem announces new staking & airdrop snapshot incentives",
                "[Sample] Sui mainnet upgrade boosts DeFi TVL and developer grants",
            ]

        for text in all_texts:
            lower = text.lower()
            matched_kw = [kw for kw in self.CATALYST_KEYWORDS if kw in lower]
            matched_neg = [kw for kw in self.NEGATIVE_KEYWORDS if kw in lower]
            if not matched_kw and not matched_neg:
                continue

            found_bases = set()
            for name, ticker in self.NAME_TO_TICKER.items():
                if re.search(rf"\b{re.escape(name)}\b", lower):
                    found_bases.add(ticker)

            for token in re.findall(r"\b[A-Z]{2,6}\b", text):
                if token in known_bases and token not in self.excluded_bases:
                    found_bases.add(token)

            for base in found_bases:
                if base in self.excluded_bases:
                    continue
                has_listing = any(lk in lower for lk in self.LISTING_KEYWORDS)
                tag = f"RISK({','.join(matched_neg)})" if matched_neg else ("LISTING_HABER" if has_listing else ",".join(matched_kw))
                hits.setdefault(base, []).append(f"{tag}: {text[:95]}")
                scores[base] = scores.get(base, 0) + (-3 if matched_neg else (3 if has_listing else 1))

        # CoinGecko Trending (dünyada en çok aranan/konuşulan coinler)
        try:
            cg_req = urllib.request.Request(self.COINGECKO_TRENDING_URL, headers={"User-Agent": "AltcoinAIAgent/9.0"}, method="GET")
            with urllib.request.urlopen(cg_req, timeout=4) as resp:
                cg_data = json.loads(resp.read().decode("utf-8"))
            for c in (cg_data.get("coins") or [])[:15]:
                item = c.get("item") or {}
                sym = str(item.get("symbol", "")).upper()
                name = str(item.get("name", ""))
                if sym and sym in known_bases and sym not in self.excluded_bases:
                    hits.setdefault(sym, []).append(f"[CoinGecko Trend] {name} ({sym}) şu an en çok arananlar arasında")
                    scores[sym] = scores.get(sym, 0) + 2
        except (urllib.error.URLError, TimeoutError, ValueError, TypeError):
            pass

        # Gemini API anahtarı tanımlıysa başlıkları Gemini'ye yorumlat
        self.last_gemini_reviews = self.gemini_analyst.analyze_headlines(hits)
        for coin, review in self.last_gemini_reviews.items():
            try:
                g_score = int(review.get("score", 0))
                sentiment = str(review.get("sentiment", "NEUTRAL")).upper()
                if sentiment == "BEARISH" or g_score < 0:
                    scores[coin] = -10
                elif sentiment == "BULLISH" and g_score > 0:
                    scores[coin] = max(scores.get(coin, 0), g_score)
            except (TypeError, ValueError):
                continue

        return hits, scores


# ==============================================================================
# 3. ARBİTRAJ TARAYICISI
# ==============================================================================
class ArbitrageScanner:
    BINANCE_BOOK_URL = "https://api.binance.com/api/v3/ticker/bookTicker"
    OKX_TICKERS_URL = "https://www.okx.com/api/v5/market/tickers?instType=SPOT"

    def __init__(self, cfg: RiskConfig) -> None:
        self.cfg = cfg

    def _get_json(self, url: str, timeout: int = 5) -> object:
        req = urllib.request.Request(url, headers={"User-Agent": "AltcoinAIAgent/8.0"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def scan_opportunities(self, bases: tuple[str, ...] = ("SOL", "SUI", "AVAX", "XRP", "ARB")) -> List[Dict[str, object]]:
        opportunities: List[Dict[str, object]] = []
        binance_books: Dict[str, tuple[float, float]] = {}
        try:
            data = self._get_json(self.BINANCE_BOOK_URL)
            if isinstance(data, list):
                for row in data:
                    sym = row.get("symbol", "")
                    bid = float(row.get("bidPrice") or 0)
                    ask = float(row.get("askPrice") or 0)
                    if bid > 0 and ask > 0:
                        binance_books[sym] = (bid, ask)
        except (urllib.error.URLError, TimeoutError, ValueError, TypeError):
            pass

        okx_books: Dict[str, tuple[float, float]] = {}
        try:
            okx_resp = self._get_json(self.OKX_TICKERS_URL)
            if isinstance(okx_resp, dict):
                for row in okx_resp.get("data", []):
                    inst = row.get("instId", "")
                    if not inst.endswith("-USDT"):
                        continue
                    sym = inst.replace("-", "")
                    bid = float(row.get("bidPx") or 0)
                    ask = float(row.get("askPx") or 0)
                    if bid > 0 and ask > 0:
                        okx_books[sym] = (bid, ask)
        except (urllib.error.URLError, TimeoutError, ValueError, TypeError):
            pass

        if not binance_books:
            binance_books = {
                "BTCUSDT": (94180.0, 94200.0),
                "SOLUSDT": (218.4, 218.5),
                "SOLBTC": (0.002329, 0.002330),
                "SUIUSDT": (4.11, 4.12),
                "SUIBTC": (0.0000436, 0.0000438),
            }
            okx_books = {"SOLUSDT": (219.25, 219.35), "SUIUSDT": (4.12, 4.13)}

        btc_bid, _ = binance_books.get("BTCUSDT", (0.0, 0.0))
        if btc_bid > 0:
            tri_fee_mult = (1.0 - self.cfg.spot_fee_rate) ** 3
            for base in bases:
                alt_usdt = binance_books.get(f"{base}USDT")
                alt_btc = binance_books.get(f"{base}BTC")
                if not alt_usdt or not alt_btc:
                    continue
                _, alt_ask = alt_usdt
                alt_btc_bid, _ = alt_btc
                net_pct = ((1.0 / alt_ask) * alt_btc_bid * btc_bid * tri_fee_mult - 1.0) * 100.0
                if net_pct >= self.cfg.min_arb_net_pct:
                    opportunities.append({
                        "type": "TRIANGULAR_BINANCE",
                        "route": f"USDT -> {base} -> BTC -> USDT",
                        "net_profit_pct": round(net_pct, 3),
                        "est_profit_usd": round(self.cfg.initial_capital_usd * (net_pct / 100.0), 2),
                    })

        cross_fee_mult = (1.0 - self.cfg.spot_fee_rate) ** 2
        for base in bases:
            sym = f"{base}USDT"
            b_book = binance_books.get(sym)
            o_book = okx_books.get(sym)
            if not b_book or not o_book:
                continue
            b_bid, b_ask = b_book
            o_bid, o_ask = o_book
            net_b_to_o = ((o_bid / b_ask) * cross_fee_mult - 1.0) * 100.0
            if net_b_to_o >= self.cfg.min_arb_net_pct:
                opportunities.append({
                    "type": "CROSS_EXCHANGE",
                    "symbol": sym,
                    "route": "Binance (Al) -> OKX (Sat)",
                    "net_profit_pct": round(net_b_to_o, 3),
                    "est_profit_usd": round(self.cfg.initial_capital_usd * (net_b_to_o / 100.0), 2),
                })
            net_o_to_b = ((b_bid / o_ask) * cross_fee_mult - 1.0) * 100.0
            if net_o_to_b >= self.cfg.min_arb_net_pct:
                opportunities.append({
                    "type": "CROSS_EXCHANGE",
                    "symbol": sym,
                    "route": "OKX (Al) -> Binance (Sat)",
                    "net_profit_pct": round(net_o_to_b, 3),
                    "est_profit_usd": round(self.cfg.initial_capital_usd * (net_o_to_b / 100.0), 2),
                })

        return opportunities


# ==============================================================================
# 4. RİSK TAKİPÇİSİ & ÇOKLU POZİSYON YÖNETİCİSİ
# ==============================================================================
class DailyRiskTracker:
    def __init__(self, cfg: RiskConfig, equity_usd: float) -> None:
        self.cfg = cfg
        self.current_day = datetime.now(timezone.utc).date()
        self.daily_pnl = 0.0
        self.peak_daily_pnl = 0.0
        self.equity_usd = equity_usd

    def reset_if_new_day(self) -> None:
        today = datetime.now(timezone.utc).date()
        if today != self.current_day:
            self.current_day = today
            self.daily_pnl = 0.0
            self.peak_daily_pnl = 0.0

    def current_floor(self) -> float:
        loss_cap = -(self.equity_usd * self.cfg.max_daily_loss_pct)
        trigger = self.equity_usd * self.cfg.daily_profit_trigger_pct
        if self.peak_daily_pnl >= trigger:
            return max(trigger * 0.85, self.peak_daily_pnl * self.cfg.trailing_keep_ratio)
        return loss_cap

    def can_trade_today(self) -> tuple[bool, str]:
        floor = self.current_floor()
        if self.daily_pnl <= floor and (self.daily_pnl != 0.0 or self.peak_daily_pnl > 0.0):
            return False, f"Günlük kilit tetiklendi (PnL: ${self.daily_pnl:.2f} <= Taban: ${floor:.2f})."
        return True, "OK"

    def record_pnl(self, pnl_usd: float) -> None:
        self.daily_pnl += pnl_usd
        self.equity_usd = max(0.0, self.equity_usd + pnl_usd)
        if self.daily_pnl > self.peak_daily_pnl:
            self.peak_daily_pnl = self.daily_pnl


class PositionManager:
    def __init__(self, cfg: RiskConfig) -> None:
        self.cfg = cfg
        self.open_positions: Dict[str, OpenPosition] = {}
        self.closed_trades: List[Dict[str, object]] = []

    def check_and_update(
        self,
        price_map: Dict[str, float],
        tracker: DailyRiskTracker,
        dry_run: bool,
    ) -> List[Dict[str, object]]:
        updates: List[Dict[str, object]] = []
        to_close: List[str] = []

        for sym, pos in self.open_positions.items():
            price = price_map.get(sym)
            if not price or price <= 0:
                updates.append({"status": "OPEN", "symbol": sym, "note": "Fiyat bekleniyor."})
                continue

            if price > pos.peak_price:
                pos.peak_price = price

            gain_pct = (price - pos.entry_price) / pos.entry_price
            if not pos.partial_taken and gain_pct >= 0.04:
                sell_qty = round(pos.quantity * 0.5, 4)
                sell_notional = pos.notional_usd * 0.5
                gross_pnl = (price - pos.entry_price) * sell_qty
                fees = sell_notional * self.cfg.spot_fee_rate * 2
                net_pnl = gross_pnl - fees
                tracker.record_pnl(net_pnl)

                exec_partial = {"sent": False, "reason": "DRY_RUN"}
                if not dry_run:
                    exec_partial = send_binance_testnet_order(sym, "SELL", sell_qty)

                pos.quantity = round(pos.quantity - sell_qty, 4)
                pos.notional_usd = round(pos.notional_usd - sell_notional, 2)
                pos.partial_taken = True
                pos.stop_loss = max(pos.stop_loss, round(pos.entry_price * 1.003, 6))
                self.closed_trades.append({
                    "closed_at": datetime.now(timezone.utc).isoformat(),
                    "opened_at": pos.opened_at,
                    "symbol": sym,
                    "close_type": "KISMİ KÂR (%50)",
                    "entry_price": pos.entry_price,
                    "exit_price": price,
                    "notional_usd": round(sell_notional, 2),
                    "net_pnl_usd": round(net_pnl, 2),
                    "net_pnl_pct": round((net_pnl / max(sell_notional, 1e-9)) * 100.0, 2),
                })
                self.closed_trades = self.closed_trades[-50:]
                updates.append({
                    "status": "PARTIAL_TP_50PCT",
                    "symbol": sym,
                    "exit_price": price,
                    "net_pnl_usd": round(net_pnl, 2),
                    "new_equity_usd": round(tracker.equity_usd, 2),
                    "execution": exec_partial,
                })

            if gain_pct >= 0.012:
                if gain_pct >= 0.08:
                    trailing_sl = max(pos.entry_price * 1.003, pos.peak_price * 0.982)
                elif gain_pct >= 0.03:
                    trailing_sl = max(pos.entry_price * 1.003, pos.peak_price * 0.978)
                else:
                    trailing_sl = pos.entry_price * 1.003  # Başabaş + komisyon koruması
                if trailing_sl > pos.stop_loss:
                    pos.stop_loss = round(trailing_sl, 6)

            if price <= pos.stop_loss:
                close_reason = "TRAILING_PROFIT_STOP" if pos.stop_loss > pos.entry_price else "STOP_LOSS"
                gross_pnl = (price - pos.entry_price) * pos.quantity
                fees = pos.notional_usd * self.cfg.spot_fee_rate * 2
                net_pnl = gross_pnl - fees
                tracker.record_pnl(net_pnl)

                exec_close = {"sent": False, "reason": "DRY_RUN"}
                if not dry_run:
                    exec_close = send_binance_testnet_order(sym, "SELL", pos.quantity)

                close_label = "TRAILING KÂR STOP" if close_reason == "TRAILING_PROFIT_STOP" else "STOP LOSS"
                self.closed_trades.append({
                    "closed_at": datetime.now(timezone.utc).isoformat(),
                    "opened_at": pos.opened_at,
                    "symbol": sym,
                    "close_type": close_label,
                    "entry_price": pos.entry_price,
                    "exit_price": price,
                    "notional_usd": round(pos.notional_usd, 2),
                    "net_pnl_usd": round(net_pnl, 2),
                    "net_pnl_pct": round((net_pnl / max(pos.notional_usd, 1e-9)) * 100.0, 2),
                })
                self.closed_trades = self.closed_trades[-50:]
                to_close.append(sym)
                updates.append({
                    "status": f"CLOSED_{close_reason}",
                    "symbol": sym,
                    "exit_price": price,
                    "net_pnl_usd": round(net_pnl, 2),
                    "new_equity_usd": round(tracker.equity_usd, 2),
                    "execution": exec_close,
                })
            else:
                unrealized = (price - pos.entry_price) * pos.quantity
                updates.append({
                    "status": "HOLDING",
                    "symbol": sym,
                    "entry_price": pos.entry_price,
                    "current_price": price,
                    "peak_price": pos.peak_price,
                    "stop_loss": pos.stop_loss,
                    "unrealized_pnl_usd": round(unrealized, 2),
                })

        for sym in to_close:
            del self.open_positions[sym]

        return updates


# ==============================================================================
# 5. CANLI BİNANCE PİYASA TARAYICISI & ANLIK FİYAT ÇEKİCİ
# ==============================================================================
class MarketScanner:
    LIVE_TICKER_URL = "https://api.binance.com/api/v3/ticker/24hr"
    TESTNET_TICKER_URL = "https://testnet.binance.vision/api/v3/ticker/24hr"
    LIVE_PRICE_URL = "https://api.binance.com/api/v3/ticker/price"
    MEXC_TICKER_URL = "https://api.mexc.com/api/v3/ticker/24hr"
    MEXC_PRICE_URL = "https://api.mexc.com/api/v3/ticker/price"
    OKX_TICKER_URL = "https://www.okx.com/api/v5/market/tickers?instType=SPOT"

    def __init__(self, risk_cfg: RiskConfig) -> None:
        self.risk_cfg = risk_cfg
        self.data_source = "FALLBACK_SAMPLE"

    def _get_json(self, url: str, timeout: int = 5) -> object:
        req = urllib.request.Request(url, headers={"User-Agent": "AltcoinAIAgent/9.0"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def fetch_live_prices(self, symbols: List[str]) -> Dict[str, float]:
        if not symbols:
            return {}
        prices: Dict[str, float] = {}
        uniq = list(dict.fromkeys(symbols))
        try:
            m_data = self._get_json(self.MEXC_PRICE_URL, timeout=4)
            if isinstance(m_data, list):
                u_set = set(uniq)
                for row in m_data:
                    sym = row.get("symbol", "")
                    if sym in u_set and "price" in row:
                        prices[sym] = float(row["price"])
        except (urllib.error.URLError, TimeoutError, ValueError, TypeError):
            pass

        missing = [s for s in uniq if s not in prices]
        if missing:
            try:
                q = urllib.parse.quote(json.dumps(missing, separators=(",", ":")))
                data = self._get_json(f"{self.LIVE_PRICE_URL}?symbols={q}", timeout=4)
                if isinstance(data, list):
                    for row in data:
                        if "symbol" in row and "price" in row:
                            prices[row["symbol"]] = float(row["price"])
            except (urllib.error.URLError, TimeoutError, ValueError, TypeError):
                pass
        return prices

    def _parse_binance_like(self, raw_tickers: list, ex_name: str) -> List[MarketSnapshot]:
        out: List[MarketSnapshot] = []
        for row in raw_tickers:
            symbol = row.get("symbol", "")
            if not symbol.endswith("USDT"):
                continue
            try:
                price = float(row["lastPrice"])
                vol_usd = float(row["quoteVolume"])
                high_24h = float(row["highPrice"])
                low_24h = float(row["lowPrice"])
                open_p = float(row.get("openPrice") or 0)
                if open_p > 0:
                    chg_pct = ((price - open_p) / open_p) * 100.0
                else:
                    raw_chg = float(row["priceChangePercent"])
                    chg_pct = raw_chg * 100.0 if ex_name == "MEXC" else raw_chg
            except (KeyError, TypeError, ValueError):
                continue
            if price <= 0 or high_24h <= 0:
                continue
            out.append(
                MarketSnapshot(
                    symbol=symbol,
                    price=price,
                    change_24h_pct=chg_pct,
                    volume_24h_usd=vol_usd,
                    high_24h=high_24h,
                    low_24h=low_24h,
                    spread_proxy_pct=(high_24h - low_24h) / price,
                    exchange=ex_name,
                )
            )
        return out

    def fetch_market_data(self) -> List[MarketSnapshot]:
        by_symbol: Dict[str, MarketSnapshot] = {}
        other_exchange_syms: set[str] = set()
        active_sources: List[str] = []

        # 1. MEXC Birincil Borsa (erken memecoin & yeni token listelemeleri)
        try:
            m_data = self._get_json(self.MEXC_TICKER_URL, timeout=6)
            if isinstance(m_data, list):
                for snap in self._parse_binance_like(m_data, "MEXC"):
                    by_symbol[snap.symbol] = snap
                active_sources.append("MEXC")
        except (urllib.error.URLError, TimeoutError, ValueError):
            pass

        # 2. Binance (diğer borsalarda olup olmadığını kontrol + yedek)
        for label, url in (("BINANCE", self.LIVE_TICKER_URL), ("BINANCE_TESTNET", self.TESTNET_TICKER_URL)):
            try:
                data = self._get_json(url, timeout=6)
                if isinstance(data, list):
                    for snap in self._parse_binance_like(data, "BINANCE"):
                        other_exchange_syms.add(snap.symbol)
                        if snap.symbol not in by_symbol:
                            by_symbol[snap.symbol] = snap
                    active_sources.append(label)
                    break
            except (urllib.error.URLError, TimeoutError, ValueError):
                continue

        # 3. OKX (erken listeleme karşılaştırması)
        try:
            o_resp = self._get_json(self.OKX_TICKER_URL, timeout=6)
            if isinstance(o_resp, dict):
                for row in o_resp.get("data", []):
                    inst = row.get("instId", "")
                    if not inst.endswith("-USDT"):
                        continue
                    sym = inst.replace("-", "")
                    other_exchange_syms.add(sym)
                active_sources.append("OKX")
        except (urllib.error.URLError, TimeoutError, ValueError):
            pass

        if not by_symbol:
            self.data_source = "FALLBACK_SAMPLE"
            return [
                MarketSnapshot("DOGEUSDT", 0.385, 6.8, 720_000_000, 0.398, 0.355, 0.112, exchange="MEXC", mexc_only=False),
                MarketSnapshot("PEPEUSDT", 0.000021, 9.2, 540_000_000, 0.000022, 0.000019, 0.142, exchange="MEXC", mexc_only=False),
                MarketSnapshot("SEIUSDT", 0.442, 8.4, 195_000_000, 0.455, 0.402, 0.120, exchange="MEXC", mexc_only=True),
            ]

        for sym, snap in by_symbol.items():
            if snap.exchange == "MEXC" and sym not in other_exchange_syms:
                snap.mexc_only = True

        self.data_source = "+".join(active_sources)
        return list(by_symbol.values())

    def filter_candidates(
        self,
        snapshots: List[MarketSnapshot],
        catalyst_hits: Dict[str, List[str]],
        news_scores: Dict[str, int],
        top_n: int = 5,
    ) -> List[MarketSnapshot]:
        primary: List[MarketSnapshot] = []
        secondary: List[MarketSnapshot] = []
        for snap in snapshots:
            base = snap.symbol[:-4] if snap.symbol.endswith("USDT") else snap.symbol
            if base in self.risk_cfg.excluded_bases:
                continue
            if snap.volume_24h_usd < self.risk_cfg.min_24h_volume_usd:
                continue
            if snap.price > self.risk_cfg.max_coin_price_usd:
                continue
            score = news_scores.get(base, 0)
            if score < 0:
                # Kötü / BEARISH haberli coinleri ele
                continue
            snap.news_score = score
            snap.news_hits = tuple(catalyst_hits.get(base, [])[:2])
            day_range = max(snap.high_24h - snap.low_24h, 1e-9)
            range_pos = (snap.price - snap.low_24h) / day_range
            if 0.015 <= snap.spread_proxy_pct <= 0.22 and 0.5 <= snap.change_24h_pct <= 18.0 and range_pos >= 0.50:
                primary.append(snap)
            else:
                secondary.append(snap)

        def rank_key(s: MarketSnapshot) -> float:
            rng = max(s.high_24h - s.low_24h, 1e-9)
            rpos = (s.price - s.low_24h) / rng
            early_bonus = 12.0 if s.mexc_only else 0.0
            return (s.news_score * 25.0) + early_bonus + s.change_24h_pct * (s.volume_24h_usd / 1e8) * (0.5 + rpos)

        primary.sort(key=rank_key, reverse=True)
        if len(primary) >= top_n:
            return primary[:top_n]
        secondary.sort(key=rank_key, reverse=True)
        return (primary + secondary)[:top_n]


class AICoordinator:
    def evaluate(self, candidates: List[MarketSnapshot], active_symbols: set[str]) -> Optional[TradeDecision]:
        available = [c for c in candidates if c.symbol not in active_symbols and c.change_24h_pct >= 0.5]
        if not available:
            return None
        best = available[0]
        stop_distance = best.price * max(0.02, min(0.06, best.spread_proxy_pct * 0.45))
        entry = best.price
        day_range = max(best.high_24h - best.low_24h, 1e-9)
        range_pos_pct = int(round(((best.price - best.low_24h) / day_range) * 100))
        target_pct = (stop_distance * 2.2) / max(entry, 1e-9)
        ratio = target_pct / max(best.spread_proxy_pct, 0.02)
        min_hrs = max(2, int(round(ratio * 10)))
        max_hrs = max(min_hrs + 4, int(round(ratio * 24)))
        parts = [
            f"24s Trend: +%{best.change_24h_pct:.2f}",
            f"Gün içi zirve: %{range_pos_pct}",
            f"Tahmini Süre: ~{min_hrs}–{max_hrs} saat",
            f"Hacim: ${best.volume_24h_usd/1e6:.1f}M",
            f"Borsa: {'MEXC (Erken)' if best.mexc_only else best.exchange}",
        ]
        if best.news_score > 0:
            hits_str = f" ({best.news_hits[0][:55]}...)" if best.news_hits else ""
            parts.append(f"Haber/Trend Puanı: +{best.news_score}{hits_str}")
        return TradeDecision(
            symbol=best.symbol,
            action="BUY",
            entry_price=entry,
            stop_loss=round(entry - stop_distance, 8),
            take_profit=round(entry + stop_distance * 2.2, 8),
            leverage=1,
            confidence=min(0.90, 0.70 + best.news_score * 0.03),
            rationale=" · ".join(parts),
        )


class RiskGuardrail:
    def __init__(self, risk_cfg: RiskConfig) -> None:
        self.cfg = risk_cfg

    def validate_and_size(self, decision: TradeDecision, tracker: DailyRiskTracker) -> Dict[str, object]:
        allowed, reason = tracker.can_trade_today()
        if not allowed:
            return {"approved": False, "reason": reason}

        base = decision.symbol[:-4] if decision.symbol.endswith("USDT") else decision.symbol
        if base in self.cfg.excluded_bases:
            return {"approved": False, "reason": f"{base} yasaklı (yalnızca altcoin modu)."}
        if decision.action == "HOLD":
            return {"approved": False, "reason": "Bekleme kararı."}
        if decision.leverage > self.cfg.max_leverage:
            return {"approved": False, "reason": f"Kaldıraç limiti ({self.cfg.max_leverage}x) aşıldı."}

        risk_per_unit = abs(decision.entry_price - decision.stop_loss)
        reward_per_unit = abs(decision.take_profit - decision.entry_price)
        if risk_per_unit <= 0:
            return {"approved": False, "reason": "Geçersiz stop-loss."}

        rr_ratio = reward_per_unit / risk_per_unit
        if rr_ratio < self.cfg.min_risk_reward:
            return {"approved": False, "reason": f"R:R yetersiz ({rr_ratio:.2f} < {self.cfg.min_risk_reward})."}

        max_risk_usd = tracker.equity_usd * self.cfg.max_risk_per_trade_pct
        stop_pct = risk_per_unit / decision.entry_price
        slot_cap_usd = (tracker.equity_usd * 0.96 * decision.leverage) / max(1, self.cfg.max_open_positions)
        position_notional_usd = min(max_risk_usd / stop_pct, slot_cap_usd)
        quantity = position_notional_usd / decision.entry_price

        return {
            "approved": True,
            "symbol": decision.symbol,
            "action": decision.action,
            "leverage": decision.leverage,
            "risk_usd": round(max_risk_usd, 2),
            "position_notional_usd": round(position_notional_usd, 2),
            "quantity": round(quantity, 4),
            "rr_ratio": round(rr_ratio, 2),
        }


def send_binance_testnet_order(symbol: str, side: str, quantity: float) -> Dict[str, object]:
    api_key = os.getenv("BINANCE_TESTNET_API_KEY")
    secret_key = os.getenv("BINANCE_TESTNET_SECRET_KEY")
    if not api_key or not secret_key:
        return {"sent": False, "reason": "Testnet API anahtarları tanımlı değil (DRY_RUN)."}

    params = {
        "symbol": symbol,
        "side": side,
        "type": "MARKET",
        "quantity": f"{quantity:.4f}",
        "recvWindow": 5000,
        "timestamp": int(time.time() * 1000),
    }
    query = urllib.parse.urlencode(params)
    signature = hmac.new(secret_key.encode("utf-8"), query.encode("utf-8"), hashlib.sha256).hexdigest()
    url = f"https://testnet.binance.vision/api/v3/order?{query}&signature={signature}"
    req = urllib.request.Request(url, headers={"X-MBX-APIKEY": api_key}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return {"sent": True, "response": json.loads(resp.read().decode("utf-8"))}
    except urllib.error.HTTPError as err:
        return {"sent": False, "reason": err.read().decode("utf-8", errors="ignore")}
    except urllib.error.URLError as err:
        return {"sent": False, "reason": str(err)}


# ==============================================================================
# 6. YEREL WEB PANELİ (http://127.0.0.1:8765)
# ==============================================================================
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Altcoin AI Agent Paneli</title>
  <style>
    * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Inter", sans-serif; }
    body { margin: 0; background: #0b0f19; color: #e2e8f0; padding: 20px; }
    .wrap { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
    .top { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 14px; flex-wrap: wrap; gap: 10px; }
    h1 { margin: 0; font-size: 20px; color: #fff; display: flex; align-items: center; gap: 10px; }
    .live-dot { width: 9px; height: 9px; border-radius: 50%; background: #34d399; display: inline-block; box-shadow: 0 0 8px #34d399; }
    .sub { font-size: 13px; color: #94a3b8; margin-top: 3px; }
    button { background: #38bdf8; color: #090d16; border: none; padding: 10px 16px; border-radius: 10px; font-weight: 700; cursor: pointer; font-size: 13px; }
    button:hover { background: #7dd3fc; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
    .card { background: #111827; border: 1px solid #1e293b; border-radius: 14px; padding: 14px 16px; }
    .label { font-size: 12px; color: #94a3b8; }
    .val { font-size: 22px; font-weight: 700; margin-top: 6px; color: #fff; }
    .hint { font-size: 12px; color: #94a3b8; margin-top: 4px; }
    .green { color: #34d399; } .red { color: #fb7185; } .sky { color: #38bdf8; } .amber { color: #fbbf24; }
    .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
    th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid #1e293b; }
    th { color: #94a3b8; font-weight: 600; font-size: 12px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; background: #0ea5e922; color: #38bdf8; border: 1px solid #0ea5e955; margin: 2px; }
    .badge-bull { background: #10b98122; color: #34d399; border-color: #10b98155; }
    .badge-bear { background: #f43f5e22; color: #fb7185; border-color: #f43f5e55; }
    .empty { color: #64748b; font-size: 13px; padding: 10px 0; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div>
        <h1><span class="live-dot"></span> Altcoin AI Agent — Gemini &amp; Anlık Panel</h1>
        <div class="sub" id="metaInfo">Veriler yükleniyor...</div>
      </div>
      <button onclick="triggerScan()">Şimdi Tara</button>
    </div>

    <div class="kpis">
      <div class="card"><div class="label">Kasa Bakiyesi</div><div class="val" id="kEquity">—</div><div class="hint" id="kMode">DRY_RUN</div></div>
      <div class="card"><div class="label">Anlık Toplam Kâr/Zarar</div><div class="val" id="kDaily">$0.00</div><div class="hint" id="kFloor">Gerçekleşen: $0.00 · Açık: $0.00</div></div>
      <div class="card"><div class="label">Açık Pozisyon Sayısı</div><div class="val sky" id="kPos">0 / 3</div><div class="hint" id="kPosSub">Yeni fırsatlar taranıyor</div></div>
      <div class="card"><div class="label">Haber &amp; Gemini Analizi</div><div class="val amber" id="kSignals">0 / 0</div><div class="hint" id="kGemini">Gemini: —</div></div>
    </div>

    <div class="card">
      <div class="label">AÇIK ALTCOIN POZİSYONLARI (GİRİŞ TUTARI, ANLIK FİYAT &amp; SAF TRAILING STOP)</div>
      <table>
        <thead><tr><th>Parite</th><th>Giriş Tutarı</th><th>Giriş Fiyatı</th><th>Anlık Fiyat / Tepe</th><th>Stop-Loss</th><th>Anlık Kâr/Zarar</th></tr></thead>
        <tbody id="tOpenPos"></tbody>
        <tfoot id="tOpenPosFoot"></tfoot>
      </table>
    </div>

    <div class="card">
      <div class="label">KAPANAN İŞLEMLER &amp; GERÇEKLEŞEN KÂR/ZARAR GEÇMİŞİ</div>
      <table>
        <thead><tr><th>Kapanış (UTC)</th><th>Parite</th><th>Kapanış Türü</th><th>İşlem Tutarı</th><th>Giriş → Çıkış</th><th>Net Kâr/Zarar</th></tr></thead>
        <tbody id="tClosedTrades"></tbody>
        <tfoot id="tClosedFoot"></tfoot>
      </table>
    </div>

    <div class="grid2">
      <div class="card">
        <div class="label">EN GÜÇLÜ 5 ALTCOIN ADAYI (CANLI FİYAT)</div>
        <table><thead><tr><th>Parite</th><th>Borsa</th><th>Anlık Fiyat</th><th>24s %</th><th>Trend/Haber</th></tr></thead><tbody id="tCoins"></tbody></table>
      </div>
      <div class="card">
        <div class="label">ARBİTRAJ FIRSATLARI (NET KOMİSYON SONRASI)</div>
        <table><thead><tr><th>Tür</th><th>Rota</th><th>Net %</th><th>Tahmini Kâr</th></tr></thead><tbody id="tArb"></tbody></table>
      </div>
    </div>

    <div class="card">
      <div class="label">HABER &amp; AİRDROP ANALİZİ (GEMİNİ YORUMU + RSS)</div>
      <div id="newsBox" style="margin-top:8px;"></div>
    </div>

    <div class="card">
      <div class="label">SON TARAMA &amp; İŞLEM GEÇMİŞİ</div>
      <table><thead><tr><th>Saat (UTC)</th><th>Kaynak</th><th>Yeni Seçilen</th><th>Durum / Not</th></tr></thead><tbody id="tLogs"></tbody></table>
    </div>
  </div>

  <script>
    let latestState = null;
    let livePrices = {};

    function renderTables() {
      const cur = latestState;
      if (!cur) return;

      const openList = cur.open_positions || [];
      document.getElementById('kPos').textContent = `${openList.length} / ${cur.max_open_positions || 3}`;
      document.getElementById('kPosSub').textContent = openList.map(p => p.symbol).join(', ') || 'Açık pozisyon yok';

      const updates = cur.position_updates || [];
      const holdingMap = {};
      updates.forEach(u => { if (u.symbol) holdingMap[u.symbol] = u; });

      let totalNotional = 0;
      let totalUnrl = 0;
      const baseEquity = Number(cur.equity_usd || 0);

      document.getElementById('tOpenPos').innerHTML = openList.map(p => {
        const u = holdingMap[p.symbol];
        const curP = livePrices[p.symbol] ?? u?.current_price ?? p.entry_price;
        const peakP = Math.max(u?.peak_price ?? p.peak_price, curP);
        const notional = Number(p.notional_usd || (p.entry_price * p.quantity) || 0);
        const unrl = (curP - p.entry_price) * p.quantity;
        const unrlPct = notional > 0 ? (unrl / notional) * 100 : 0;
        const allocPct = baseEquity > 0 ? (notional / baseEquity) * 100 : 0;
        totalNotional += notional;
        totalUnrl += unrl;
        return `<tr>
          <td><strong>${p.symbol}</strong> <span class="badge">${p.exchange || 'MEXC'}</span><div class="hint" style="margin-top:3px;color:#7dd3fc;max-width:340px;line-height:1.35;">${p.rationale || 'Yükseliş trendi + hacim kriteriyle seçildi.'}</div></td>
          <td><strong>$${notional.toFixed(2)}</strong><div class="hint" style="margin-top:2px;">${Number(p.quantity).toFixed(4)} adet (%${allocPct.toFixed(0)})</div></td>
          <td>$${p.entry_price}</td>
          <td><strong>$${curP}</strong> / $${peakP}</td>
          <td>$${p.stop_loss}</td>
          <td class="${unrl >= 0 ? 'green' : 'red'}"><strong>${unrl >= 0 ? '+' : ''}$${unrl.toFixed(2)}</strong> (${unrlPct >= 0 ? '+' : ''}%${unrlPct.toFixed(2)})</td>
        </tr>`;
      }).join('') || '<tr><td colspan="6" class="empty">Henüz açık pozisyon yok.</td></tr>';

      document.getElementById('tOpenPosFoot').innerHTML = openList.length > 0
        ? `<tr style="background:#0f172a;font-weight:700;">
             <td>TOPLAM (${openList.length})</td>
             <td class="sky">$${totalNotional.toFixed(2)}</td>
             <td colspan="3" style="color:#94a3b8;font-weight:400;">Açık pozisyonların anlık net durumu</td>
             <td class="${totalUnrl >= 0 ? 'green' : 'red'}">${totalUnrl >= 0 ? '+' : ''}$${totalUnrl.toFixed(2)}</td>
           </tr>`
        : '';

      const realizedDaily = Number(cur.daily_pnl_usd || 0);
      const totalPnl = realizedDaily + totalUnrl;
      const liveEquity = baseEquity + totalUnrl;
      const totalPnlPct = baseEquity > 0 ? (totalPnl / baseEquity) * 100 : 0;

      document.getElementById('kEquity').textContent = `$${liveEquity.toFixed(2)}`;
      document.getElementById('kMode').textContent = `Bağlı: $${totalNotional.toFixed(2)} · Boşta: $${Math.max(0, baseEquity - totalNotional).toFixed(2)}`;

      const dEl = document.getElementById('kDaily');
      dEl.textContent = `${totalPnl >= 0 ? '+' : ''}$${totalPnl.toFixed(2)} (${totalPnlPct >= 0 ? '+' : ''}%${totalPnlPct.toFixed(2)})`;
      dEl.className = `val ${totalPnl >= 0 ? 'green' : 'red'}`;
      document.getElementById('kFloor').textContent = `Gerçekleşen: ${realizedDaily >= 0 ? '+' : ''}$${realizedDaily.toFixed(2)} · Açık: ${totalUnrl >= 0 ? '+' : ''}$${totalUnrl.toFixed(2)} · Taban: $${Number(cur.daily_floor_usd).toFixed(2)}`;

      document.getElementById('tCoins').innerHTML = (cur.top_altcoins || []).map(c => {
        const p = livePrices[c.symbol] ?? c.price;
        return `<tr><td><strong>${c.symbol}</strong><div class="hint" style="margin-top:2px;">Hacim: $${c.volume_m ?? '—'}M · Zirve: %${c.range_pos_pct ?? '—'}</div></td><td><span class="badge ${c.mexc_only ? 'badge-bull' : ''}">${c.mexc_only ? 'MEXC (Erken)' : (c.exchange || 'MEXC')}</span></td><td><strong>$${p}</strong></td><td class="${c.change_24h_pct >= 0 ? 'green' : 'red'}">${Number(c.change_24h_pct || 0).toFixed(2)}%</td><td>${c.news_score}</td></tr>`;
      }).join('') || '<tr><td colspan="5" class="empty">Aday bulunamadı</td></tr>';
    }

    async function refreshStatus() {
      try {
        const res = await fetch('/api/status');
        const data = await res.json();
        const cur = data.latest;
        if (!cur) return;
        latestState = cur;

        document.getElementById('metaInfo').textContent = `Son tam tarama: ${cur.timestamp.slice(11,19)} UTC · Kaynak: ${cur.data_source}`;
        document.getElementById('kEquity').textContent = `$${Number(cur.equity_usd).toFixed(2)}`;
        document.getElementById('kMode').textContent = `Mod: ${cur.execution?.reason || 'Aktif'}`;
        const dEl = document.getElementById('kDaily');
        dEl.textContent = `${cur.daily_pnl_usd >= 0 ? '+' : ''}$${Number(cur.daily_pnl_usd).toFixed(2)}`;
        dEl.className = `val ${cur.daily_pnl_usd >= 0 ? 'green' : 'red'}`;
        document.getElementById('kFloor').textContent = `Günlük Kilit Tabanı: $${Number(cur.daily_floor_usd).toFixed(2)}`;

        document.getElementById('kSignals').textContent = `${cur.news_catalyst_coins.length} Haber / ${cur.arbitrage_opportunities.length} Arb`;
        document.getElementById('kGemini').textContent = cur.gemini_active ? 'Gemini API: Aktif' : 'Gemini API: Anahtar bekleniyor (Negatif filtre aktif)';

        document.getElementById('tArb').innerHTML = (cur.arbitrage_opportunities || []).map(a =>
          `<tr><td>${a.type}</td><td>${a.route}</td><td class="green">+%${a.net_profit_pct}</td><td>$${a.est_profit_usd ?? a.est_profit_on_150_usd}</td></tr>`
        ).join('') || '<tr><td colspan="4" class="empty">Şu an kârlı arbitraj farkı yok</td></tr>';

        const gReviews = cur.gemini_reviews || {};
        const newsHtml = Object.entries(cur.news_details || {}).map(([coin, list]) => {
          const g = gReviews[coin];
          const gBadge = g ? `<span class="badge ${g.sentiment === 'BULLISH' ? 'badge-bull' : g.sentiment === 'BEARISH' ? 'badge-bear' : ''}">${g.sentiment} (${g.score})</span>` : '';
          const gText = g?.summary_tr ? `<div style="font-size:12px;color:#38bdf8;margin-top:2px;">Gemini: ${g.summary_tr}</div>` : '';
          return `<div style="margin-bottom:8px;"><span class="badge">${coin}</span>${gBadge} <span style="font-size:12px;color:#cbd5e1;">${list[0]}</span>${gText}</div>`;
        }).join('');
        document.getElementById('newsBox').innerHTML = newsHtml || '<div class="empty">Son taramada yeni airdrop/gelişme haberi yakalanmadı.</div>';

        const closedList = data.closed_trades || cur.closed_trades || [];
        let closedTotal = 0;
        let winCnt = 0;
        document.getElementById('tClosedTrades').innerHTML = closedList.map(ct => {
          const pnl = Number(ct.net_pnl_usd || 0);
          closedTotal += pnl;
          if (pnl > 0) winCnt++;
          const badgeCls = pnl >= 0 ? 'badge-bull' : 'badge-bear';
          return `<tr>
            <td>${String(ct.closed_at || '').slice(5, 19).replace('T', ' ')}</td>
            <td><strong>${ct.symbol}</strong></td>
            <td><span class="badge ${badgeCls}">${ct.close_type}</span></td>
            <td>$${Number(ct.notional_usd || 0).toFixed(2)}</td>
            <td>$${ct.entry_price} → $${ct.exit_price}</td>
            <td class="${pnl >= 0 ? 'green' : 'red'}"><strong>${pnl >= 0 ? '+' : ''}$${pnl.toFixed(2)}</strong> (${ct.net_pnl_pct >= 0 ? '+' : ''}%${Number(ct.net_pnl_pct || 0).toFixed(2)})</td>
          </tr>`;
        }).join('') || '<tr><td colspan="6" class="empty">Henüz kapanan işlem yok.</td></tr>';

        document.getElementById('tClosedFoot').innerHTML = closedList.length > 0
          ? `<tr style="background:#0f172a;font-weight:700;">
               <td colspan="3">TOPLAM (${closedList.length} işlem · ${winCnt} kâr / ${closedList.length - winCnt} zarar)</td>
               <td colspan="2" style="color:#94a3b8;font-weight:400;">Gerçekleşen toplam net sonuç</td>
               <td class="${closedTotal >= 0 ? 'green' : 'red'}">${closedTotal >= 0 ? '+' : ''}$${closedTotal.toFixed(2)}</td>
             </tr>`
          : '';

        document.getElementById('tLogs').innerHTML = (data.history || []).slice().reverse().map(h =>
          `<tr><td>${h.timestamp.slice(11,19)}</td><td>${h.data_source}</td><td>${h.ai_decision ? h.ai_decision.symbol : '—'}</td><td>${h.execution?.reason || '—'}</td></tr>`
        ).join('');

        renderTables();
      } catch (e) {}
    }

    async function refreshLivePrices() {
      try {
        const res = await fetch('/api/live-prices');
        const data = await res.json();
        if (data.prices) {
          livePrices = data.prices;
          renderTables();
        }
      } catch (e) {}
    }

    async function triggerScan() {
      await fetch('/api/scan', { method: 'POST' });
      await refreshStatus();
      await refreshLivePrices();
    }

    refreshStatus();
    setInterval(refreshStatus, 10000);
    setInterval(refreshLivePrices, 3000);
  </script>
</body>
</html>
"""


class AgentRuntime:
    def __init__(self, dry_run: bool = True, log_file: str = "trade_log.jsonl") -> None:
        self.cfg = RiskConfig()
        self.scanner = MarketScanner(self.cfg)
        self.news_scanner = NewsCatalystScanner(self.cfg.excluded_bases)
        self.arb_scanner = ArbitrageScanner(self.cfg)
        self.ai = AICoordinator()
        self.guardrail = RiskGuardrail(self.cfg)
        self.tracker = DailyRiskTracker(self.cfg, self.cfg.initial_capital_usd)
        self.pos_manager = PositionManager(self.cfg)
        self.dry_run = dry_run
        self.log_file = log_file
        self.lock = threading.Lock()
        self.latest_record: Optional[Dict[str, object]] = None
        self.history: List[Dict[str, object]] = []

    def get_live_watched_prices(self) -> Dict[str, float]:
        symbols: List[str] = list(self.pos_manager.open_positions.keys())
        if self.latest_record:
            for c in self.latest_record.get("top_altcoins", []):
                if isinstance(c, dict) and "symbol" in c:
                    symbols.append(str(c["symbol"]))
        prices = self.scanner.fetch_live_prices(symbols)
        if prices and self.pos_manager.open_positions:
            with self.lock:
                self.pos_manager.check_and_update(prices, self.tracker, dry_run=self.dry_run)
        return prices

    def step(self) -> Dict[str, object]:
        with self.lock:
            self.tracker.reset_if_new_day()
            all_markets = self.scanner.fetch_market_data()
            price_map = {m.symbol: m.price for m in all_markets}
            known_bases = {m.symbol[:-4] for m in all_markets if m.symbol.endswith("USDT")}

            pos_updates = self.pos_manager.check_and_update(price_map, self.tracker, dry_run=self.dry_run)
            catalyst_hits, news_scores = self.news_scanner.scan_catalysts(known_bases)
            arb_opportunities = self.arb_scanner.scan_opportunities()
            candidates = self.scanner.filter_candidates(all_markets, catalyst_hits, news_scores, top_n=5)

            decision = None
            sized = None
            execution = {"sent": False, "reason": f"Maksimum açık pozisyon ({self.cfg.max_open_positions}) dolu."}

            if len(self.pos_manager.open_positions) < self.cfg.max_open_positions:
                active_syms = set(self.pos_manager.open_positions.keys())
                decision = self.ai.evaluate(candidates, active_syms)
                sized = self.guardrail.validate_and_size(decision, self.tracker) if decision else None
                if sized and sized.get("approved") and decision:
                    sym = str(sized["symbol"])
                    self.pos_manager.open_positions[sym] = OpenPosition(
                        symbol=sym,
                        entry_price=decision.entry_price,
                        quantity=float(sized["quantity"]),
                        notional_usd=float(sized["position_notional_usd"]),
                        stop_loss=decision.stop_loss,
                        take_profit=decision.take_profit,
                        peak_price=decision.entry_price,
                        opened_at=datetime.now(timezone.utc).isoformat(),
                        rationale=decision.rationale,
                        exchange=next((c.exchange for c in candidates if c.symbol == sym), "MEXC"),
                    )
                    execution = (
                        {"sent": False, "reason": f"DRY_RUN sanal pozisyon açıldı ({sym})."}
                        if self.dry_run
                        else send_binance_testnet_order(sym, "BUY", float(sized["quantity"]))
                    )
                else:
                    execution = {"sent": False, "reason": "Yeni uygun aday veya onay yok."}

            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data_source": self.scanner.data_source,
                "gemini_active": bool(load_gemini_api_key()),
                "gemini_reviews": self.news_scanner.last_gemini_reviews,
                "news_feeds_active": self.news_scanner.feeds_ok,
                "news_catalyst_coins": list(catalyst_hits.keys()),
                "news_details": {k: v[:1] for k, v in catalyst_hits.items()},
                "arbitrage_opportunities": arb_opportunities,
                "equity_usd": round(self.tracker.equity_usd, 2),
                "daily_pnl_usd": round(self.tracker.daily_pnl, 2),
                "daily_floor_usd": round(self.tracker.current_floor(), 2),
                "max_open_positions": self.cfg.max_open_positions,
                "open_positions": [p.__dict__ for p in self.pos_manager.open_positions.values()],
                "closed_trades": list(reversed(self.pos_manager.closed_trades[-30:])),
                "position_updates": pos_updates,
                "top_altcoins": [
                    {
                        "symbol": c.symbol,
                        "exchange": c.exchange,
                        "mexc_only": c.mexc_only,
                        "price": c.price,
                        "change_24h_pct": c.change_24h_pct,
                        "news_score": c.news_score,
                        "volume_m": round(c.volume_24h_usd / 1e6, 1),
                        "range_pos_pct": int(round(((c.price - c.low_24h) / max(c.high_24h - c.low_24h, 1e-9)) * 100)),
                    }
                    for c in candidates
                ],
                "ai_decision": decision.__dict__ if decision else None,
                "guardrail_result": sized,
                "execution": execution,
            }
            self.latest_record = record
            self.history.append(record)
            self.history = self.history[-20:]
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
            return record


def start_web_panel(runtime: AgentRuntime, port: int = 8765, host: str = "127.0.0.1") -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return

            if self.path == "/api/status":
                payload = json.dumps({"latest": runtime.latest_record, "history": runtime.history, "closed_trades": list(reversed(runtime.pos_manager.closed_trades[-30:]))}, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path == "/api/live-prices":
                prices = runtime.get_live_watched_prices()
                payload = json.dumps({"prices": prices}, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(payload)
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(DASHBOARD_HTML.encode("utf-8"))

        def do_POST(self) -> None:
            if self.path == "/api/scan":
                runtime.step()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return
            self.send_response(404)
            self.end_headers()

    class ReusableTCPServer(socketserver.TCPServer):
        allow_reuse_address = True

    server = ReusableTCPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def main() -> None:
    once = "--once" in sys.argv
    is_cloud = bool(os.getenv("PORT")) or bool(os.getenv("RENDER"))
    headless = ("--headless" in sys.argv) or is_cloud
    interval_sec = 60
    port = int(os.getenv("PORT", "8765"))
    host = "0.0.0.0" if is_cloud else "127.0.0.1"

    runtime = AgentRuntime(dry_run=True)

    if once:
        first = runtime.step()
        print(json.dumps(first, indent=2, ensure_ascii=False))
        return

    start_web_panel(runtime, port=port, host=host)
    threading.Thread(target=runtime.step, daemon=True).start()
    url = f"http://{host}:{port}"
    print(f"Panel aktif: {url} (60 sn tam tarama, 3 sn anlık fiyat. Durdurmak için Ctrl+C)")
    if not headless:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        while True:
            time.sleep(interval_sec)
            runtime.step()
    except KeyboardInterrupt:
        print("\nBot ve panel güvenli şekilde durduruldu.")


if __name__ == "__main__":
    main()
