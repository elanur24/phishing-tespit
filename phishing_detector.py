#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Phishing E-posta Tespit Aracı
=============================
.eml dosyalarını analiz ederek oltalama (phishing) belirtilerini arar ve
0-100 arası bir risk puanı verir.

İncelenenler:
  1. Kimlik doğrulama  : SPF / DKIM / DMARC sonuçları, DKIM alan hizalaması
  2. Gönderen          : From / Reply-To / Return-Path tutarsızlıkları,
                         görünen adda marka taklidi, benzer görünümlü alan adları
  3. Bağlantılar       : metin-adres uyuşmazlığı, IP adresi, URL kısaltıcı,
                         punycode, şüpheli TLD, '@' hilesi, aşırı alt alan adı
  4. İçerik            : aciliyet / şifre isteme / ödül ifadeleri, HTML form,
                         şifre giriş alanı
  5. Ekler             : çift uzantı, çalıştırılabilir dosya, makrolu belge,
                         HTML ek, RLO karakteri

Yalnızca Python standart kütüphanesi kullanılır.
--dns seçeneği için isteğe bağlı:  pip install dnspython

Kullanım:
  python phishing_detector.py mail.eml
  python phishing_detector.py ornekler/ --html rapor.html
  python phishing_detector.py mail.eml --json
"""

import argparse
import email
import html
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

# =============================================================================
# Bilgi tabanı
# =============================================================================

# İki parçalı üst düzey alan adları (base_domain hesabı için)
MULTI_PART_TLDS = {
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "k12.tr", "bel.tr",
    "gen.tr", "av.tr", "biz.tr", "info.tr", "web.tr", "tv.tr",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp", "com.br", "co.in",
}

# Marka anahtar kelimesi -> markanın resmi alan adları
BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com", "apple.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com"],
    "office365": ["microsoft.com", "office.com", "microsoftonline.com"],
    "outlook": ["outlook.com", "microsoft.com", "live.com", "office.com"],
    "google": ["google.com", "google.com.tr", "googleapis.com", "googleusercontent.com", "gstatic.com"],
    "gmail": ["gmail.com", "google.com"],
    "amazon": ["amazon.com", "amazon.com.tr", "amazon.de", "amazonaws.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "facebookmail.com", "meta.com"],
    "instagram": ["instagram.com", "facebookmail.com"],
    "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com"],
    "dhl": ["dhl.com", "dhl.com.tr"],
    "garanti": ["garantibbva.com.tr", "garanti.com.tr"],
    "ziraat": ["ziraatbank.com.tr", "ziraat.com.tr"],
    "akbank": ["akbank.com", "akbank.com.tr"],
    "isbank": ["isbank.com.tr"],
    "yapikredi": ["yapikredi.com.tr"],
    "halkbank": ["halkbank.com.tr"],
    "vakifbank": ["vakifbank.com.tr"],
    "qnb": ["qnb.com.tr"],
    "enpara": ["enpara.com"],
    "papara": ["papara.com"],
    "ptt": ["ptt.gov.tr", "pttavm.com"],
    "edevlet": ["turkiye.gov.tr"],
    "turkcell": ["turkcell.com.tr"],
    "vodafone": ["vodafone.com.tr", "vodafone.com"],
    "trendyol": ["trendyol.com"],
    "hepsiburada": ["hepsiburada.com"],
    "sahibinden": ["sahibinden.com"],
    "yurticikargo": ["yurticikargo.com"],
    "araskargo": ["araskargo.com.tr"],
}

URL_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly",
    "s.id", "tiny.cc", "lnkd.in", "v.gd", "shorte.st",
}

# Kötüye kullanımı yaygın / ucuz üst düzey alan adları
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "tk", "ml", "ga", "cf", "gq",
    "work", "rest", "country", "kim", "loan", "win", "bid", "icu", "cyou",
    "buzz", "monster", "sbs", "cfd", "lol", "quest", "support",
}

FREE_MAIL = {
    "gmail.com", "hotmail.com", "outlook.com", "live.com", "yahoo.com",
    "yandex.com", "yandex.com.tr", "icloud.com", "mail.ru", "proton.me",
    "protonmail.com", "gmx.com", "aol.com",
}

# İçerik ifadeleri (ASCII'ye indirgenmiş metin üzerinde aranan regex kalıpları)
KEYWORD_GROUPS = {
    "aciliyet": (8, "Aciliyet / tehdit ifadeleri", [
        r"acil(en)?\b", r"derhal", r"24 saat", r"48 saat", r"son uyari", r"son gun",
        r"askiya al", r"kapatilacak", r"bloke", r"kisitlan", r"engellen",
        r"urgent", r"immediately", r"within 24 hours", r"suspended",
        r"final notice", r"action required",
    ]),
    "kimlik": (10, "Şifre / kimlik bilgisi talebi", [
        r"sifre", r"parola", r"dogrulay", r"dogrulama", r"kimlik bilgi",
        r"kart bilgi", r"kart numara", r"cvv", r"tc kimlik", r"giris yap",
        r"oturum ac", r"bilgilerinizi guncelle", r"verify your", r"confirm your",
        r"password", r"sign in", r"log ?in\b", r"update your payment",
    ]),
    "yem": (5, "Ödül / fatura / kargo yemi", [
        r"kazandiniz", r"odul", r"hediye", r"tebrikler", r"iade",
        r"teslim edilemedi", r"gumruk", r"you have won", r"prize", r"refund",
        r"gift card", r"lottery",
    ]),
}

DANGEROUS_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf",
    "ps1", "hta", "jar", "msi", "lnk", "iso", "img", "vhd", "vhdx", "cpl",
    "reg", "dll", "apk", "one",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}
DECOY_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp3", "mp4"}

# Benzer görünen karakterler (alan adı karşılaştırması için)
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"),
              ("|", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"),
              ("8", "b"), ("$", "s")]
# Kiril vb. harflerin Latin karşılıkları
CONFUSABLES = str.maketrans("аеорсухіјԁɡӏ", "aeopcyxijdgl")

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\]\[)]+", re.I)


# =============================================================================
# Yardımcı fonksiyonlar
# =============================================================================

def fold(text: str) -> str:
    """Türkçe karakterleri ASCII'ye indirger, küçük harfe çevirir (İ/I sorunu dahil)."""
    text = text.replace("I", "ı").replace("İ", "i").lower()
    return text.translate(str.maketrans("ışğüöçâîû", "isguocaiu"))


def base_domain(host: str) -> str:
    """'mail.ornek.com.tr' -> 'ornek.com.tr' (yaklaşık kayıtlı alan adı)."""
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def tokens(host: str):
    return [t for t in re.split(r"[.\-_]", host.lower()) if t]


def is_legit(host: str, domains) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def decode_idn(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except Exception:
        return host


def skeleton(s: str) -> str:
    for a, b in HOMOGLYPHS:
        s = s.replace(a, b)
    return s


def levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_lookalike(host: str):
    """Alan adı bilinen bir markayı taklit ediyor mu? (paypa1, arnazon, garantı...)"""
    toks = []
    uni = decode_idn(host)
    if uni != host:  # punycode çözüldüyse önce Unicode hâlini kontrol et (garantı -> garanti)
        toks += [(t, True) for t in tokens(fold(uni).translate(CONFUSABLES))]
    toks += [(t, False) for t in tokens(host)]
    for tok, from_unicode in toks:
        if len(tok) < 4:
            continue
        for legit in BRANDS.values():
            if is_legit(host, legit):
                continue
            for d in legit:
                name = d.split(".")[0]
                if tok == name:
                    if from_unicode:
                        return tok, d
                    continue
                if skeleton(tok) == skeleton(name) or (len(name) >= 6 and levenshtein(tok, name) == 1):
                    return tok, d
    return None


def brand_in_host(host: str):
    """Marka adı geçiyor ama alan adı markaya ait değil mi? (paypal-guvenlik.com)"""
    toks = tokens(host)
    for kw, legit in BRANDS.items():
        if any(t.startswith(kw) for t in toks) and not is_legit(host, legit):
            return kw
    return None


def brand_in_text(text: str):
    """Görünen ad gibi bir metinde marka adı geçiyor mu?"""
    f = fold(text)
    variants = {f, re.sub(r"[\s\-_.]+", "", f)}
    for kw in BRANDS:
        for v in variants:
            if re.search(r"\b" + re.escape(kw), v):
                return kw
    return None


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)", host))  # ondalık/hex IP hilesi


def short(s: str, n: int = 90) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


def domain_issues(host: str):
    """Bir alan adı için (anahtar, başlık, detay, puan) listesi döndürür."""
    issues = []
    labels = host.split(".")
    if any(lbl.startswith("xn--") for lbl in labels):
        issues.append(("punycode", "Punycode (uluslararası) alan adı — harf taklidi olabilir",
                       f"{host}  →  {decode_idn(host)}", 15))
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        issues.append(("tld", "Kötüye kullanımı yaygın üst düzey alan adı",
                       f"{host}  (.{tld})", 8))
    la = brand_lookalike(host)
    if la:
        issues.append(("lookalike", "Bilinen bir markaya benzeyen alan adı (lookalike)",
                       f"{host}  —  '{la[0]}' ≈ {la[1]}", 25))
    else:
        b = brand_in_host(host)
        if b:
            issues.append(("brand", "Marka adı, markaya ait olmayan bir alan adında",
                           f"{host}  —  '{b}' markasının resmi alanı: {', '.join(BRANDS[b][:2])}", 20))
    return issues


def get_text(part) -> str:
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        cs = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(cs, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")


# =============================================================================
# HTML ayrıştırıcı: bağlantılar, formlar, şifre alanları, görünür metin
# =============================================================================

class HTMLExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []          # (href, görünen metin)
        self.forms = []          # form action adresleri
        self.password_inputs = 0
        self.text_parts = []
        self._cur = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a":
            self._cur = [a.get("href", ""), []]
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_inputs += 1
        elif tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag == "a" and self._cur is not None:
            text = " ".join("".join(self._cur[1]).split())
            if self._cur[0]:
                self.links.append((self._cur[0], text))
            self._cur = None
        elif tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data + " ")
        if self._cur is not None:
            self._cur[1].append(data)


# =============================================================================
# Analiz
# =============================================================================

@dataclass
class Finding:
    category: str
    title: str
    detail: str = ""
    points: int = 0
    ok: bool = False

    @property
    def severity(self) -> str:
        if self.ok:
            return "TAMAM"
        if self.points >= 20:
            return "YÜKSEK"
        if self.points >= 10:
            return "ORTA"
        if self.points > 0:
            return "DÜŞÜK"
        return "BİLGİ"

    def to_dict(self):
        return {"kategori": self.category, "seviye": self.severity, "baslik": self.title,
                "detay": self.detail, "puan": self.points}


class EmailAnalyzer:
    def __init__(self, msg, use_dns: bool = False):
        self.msg = msg
        self.use_dns = use_dns
        self.findings = []
        self.from_name, addr = parseaddr(str(msg.get("From", "")))
        self.from_addr = addr.lower()
        self.from_domain = self.from_addr.rsplit("@", 1)[1] if "@" in self.from_addr else ""
        self.plain_texts, self.html_parsers, self.attachments = [], [], []
        self._extract_parts()

    # -- yardımcılar --------------------------------------------------------
    def add(self, category, title, detail="", points=0, ok=False):
        self.findings.append(Finding(category, title, detail, points, ok))

    def _extract_parts(self):
        for part in self.msg.walk():
            if part.is_multipart():
                continue
            disp = part.get_content_disposition()
            filename = part.get_filename()
            if disp == "attachment" or (filename and disp != "inline"):
                self.attachments.append(filename or "(adsız ek)")
                continue
            ctype = part.get_content_type()
            if ctype == "text/plain":
                self.plain_texts.append(get_text(part))
            elif ctype == "text/html":
                p = HTMLExtractor()
                try:
                    p.feed(get_text(part))
                    p.close()
                except Exception:
                    pass
                self.html_parsers.append(p)

    # -- 1. Kimlik doğrulama -------------------------------------------------
    def check_authentication(self):
        cat = "Kimlik doğrulama"
        results = {}
        ar_all = self.msg.get_all("Authentication-Results") or []
        if ar_all:
            # En üstteki başlık, e-postayı alan (sizin) sunucunuz tarafından eklenir.
            ar = str(ar_all[0])
            for mech in ("spf", "dkim", "dmarc"):
                m = re.search(rf"\b{mech}\s*=\s*([a-zA-Z]+)", ar)
                if m:
                    results[mech] = m.group(1).lower()
        if "spf" not in results and self.msg.get("Received-SPF"):
            m = re.match(r"\s*([a-zA-Z]+)", str(self.msg.get("Received-SPF")))
            if m:
                results["spf"] = m.group(1).lower()

        if not results:
            self.add(cat, "SPF/DKIM/DMARC sonucu bulunamadı",
                     "Authentication-Results başlığı yok; gönderenin gerçekliği doğrulanamıyor. "
                     "E-postayı istemcinizden 'orijinali indir' ile aldığınızdan emin olun.", 5)
        else:
            pts_table = {
                "spf": {"fail": 20, "softfail": 10, "neutral": 5, "none": 5},
                "dkim": {"fail": 15, "none": 5, "neutral": 5, "policy": 5},
                "dmarc": {"fail": 25, "none": 5},
            }
            explain = {
                "spf": "Gönderen sunucu bu alan adı adına e-posta göndermeye yetkili mi?",
                "dkim": "E-postanın dijital imzası geçerli mi, yolda değiştirilmiş mi?",
                "dmarc": "From alanı SPF/DKIM ile hizalı mı? (alan adı sahibinin politikası)",
            }
            for mech in ("spf", "dkim", "dmarc"):
                r = results.get(mech)
                name = mech.upper()
                if r is None:
                    self.add(cat, f"{name} sonucu yok", explain[mech], 3)
                elif r in ("pass", "bestguesspass"):
                    self.add(cat, f"{name}: {r}", explain[mech], ok=True)
                else:
                    self.add(cat, f"{name}: {r}", explain[mech], pts_table[mech].get(r, 5))

        # DKIM imzası gönderen alanına mı ait?
        sigs = self.msg.get_all("DKIM-Signature") or []
        ds = []
        for s in sigs:
            m = re.search(r"\bd=([^;\s]+)", str(s))
            if m:
                ds.append(m.group(1).lower())
        if ds and self.from_domain and base_domain(self.from_domain) not in {base_domain(d) for d in ds}:
            self.add(cat, "DKIM imzası gönderenden farklı bir alana ait",
                     f"İmzalayan: {', '.join(ds)}  /  Gönderen: {self.from_domain}", 5)

    # -- 2. Gönderen ---------------------------------------------------------
    def check_sender(self):
        cat = "Gönderen"
        if not self.from_addr:
            self.add(cat, "Geçerli bir From adresi yok", "", 10)
            return
        fd = self.from_domain

        m = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", self.from_name)
        if m and m.group(0).lower() != self.from_addr:
            self.add(cat, "Görünen ad başka bir e-posta adresi içeriyor",
                     f"Görünen: {m.group(0)}  /  Gerçek: {self.from_addr}", 20)

        brand = brand_in_text(self.from_name)
        if brand and not is_legit(fd, BRANDS[brand]):
            self.add(cat, "Görünen adda marka var ama gönderen alanı o markaya ait değil",
                     f"\"{self.from_name}\" <{self.from_addr}>  —  beklenen: {', '.join(BRANDS[brand][:2])}", 20)

        for _key, title, detail, pts in domain_issues(fd):
            self.add(cat, f"Gönderen alanı: {title}", detail, pts)

        rt = self.msg.get("Reply-To")
        if rt:
            rta = parseaddr(str(rt))[1].lower()
            if "@" in rta:
                rtd = rta.rsplit("@", 1)[1]
                if base_domain(rtd) != base_domain(fd):
                    extra = "  (ücretsiz e-posta servisi!)" if rtd in FREE_MAIL else ""
                    self.add(cat, "Yanıtlar başka bir adrese gidiyor (Reply-To)",
                             f"From: {self.from_addr}  →  Reply-To: {rta}{extra}", 15)

        rp = self.msg.get("Return-Path")
        if rp:
            rpa = parseaddr(str(rp))[1].lower()
            if "@" in rpa and base_domain(rpa.rsplit("@", 1)[1]) != base_domain(fd):
                self.add(cat, "Return-Path farklı bir alan adına ait",
                         f"{rpa}  (toplu e-posta servislerinde normal olabilir)", 3)

    # -- 3. Bağlantılar ------------------------------------------------------
    def check_links(self):
        links = []
        for p in self.html_parsers:
            links += p.links
        for t in self.plain_texts:
            for m in URL_RE.finditer(t):
                links.append((m.group(0).rstrip(".,;:!?'\""), None))

        issues = {}

        def flag(key, title, pts, detail):
            issues.setdefault(key, [title, pts, []])[2].append(detail)

        seen, urls = set(), set()
        for url, text in links:
            if (url, text) in seen:
                continue
            seen.add((url, text))
            u = url.strip()
            low = u.lower()
            if low.startswith("javascript:"):
                flag("js", "JavaScript bağlantısı", 10, short(u))
                continue
            if low.startswith("data:"):
                flag("data", "data: URI bağlantısı (gömülü sayfa)", 15, short(u))
                continue
            if low.startswith("www."):
                u = "http://" + u
            p = urlparse(u)
            if p.scheme not in ("http", "https"):
                continue
            host = (p.hostname or "").rstrip(".")
            if not host:
                continue
            urls.add(u)
            s = short(u)

            if "@" in p.netloc:
                flag("userinfo", "Adreste '@' hilesi (gerçek hedef @ işaretinden sonra)", 15, s)
            if is_ip(host):
                flag("ip", "Alan adı yerine çıplak IP adresi", 15, s)
            else:
                for key, title, detail, pts in domain_issues(host):
                    flag(key, title, pts, detail)
                if host in URL_SHORTENERS or base_domain(host) in URL_SHORTENERS:
                    flag("shortener", "URL kısaltıcı (gerçek hedef gizleniyor)", 8, s)
                if len(host.split(".")) >= 5:
                    flag("subdomain", "Aşırı uzun / çok katmanlı alan adı", 5, host)
            try:
                port = p.port
            except ValueError:
                port = None
            if port and port not in (80, 443):
                flag("port", "Standart dışı port", 5, s)
            if p.scheme == "http":
                flag("http", "Şifrelenmemiş (http) bağlantı", 3, s)

            # Görünen metin bir adres gibi görünüyor ama başka yere gidiyorsa
            if text:
                m = re.search(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", text.lower())
                if m and base_domain(m.group(1)) != base_domain(host):
                    flag("mismatch", "Bağlantı metni ile gerçek hedef farklı", 25,
                         f"görünen: {short(text, 50)}  →  gerçek: {s}")

        for title, pts, details in issues.values():
            uniq = list(dict.fromkeys(details))
            detail = "\n".join(uniq[:5])
            if len(uniq) > 5:
                detail += f"\n... ve {len(uniq) - 5} tane daha"
            self.add("Bağlantılar", f"{title} ({len(uniq)})", detail, pts)
        if urls and not issues:
            self.add("Bağlantılar", f"{len(urls)} bağlantı incelendi, belirgin sorun yok", ok=True)
        elif not urls:
            self.add("Bağlantılar", "E-postada bağlantı yok")

    # -- 4. İçerik -----------------------------------------------------------
    def check_content(self):
        cat = "İçerik"
        texts = list(self.plain_texts) + ["".join(p.text_parts) for p in self.html_parsers]
        subject = str(self.msg.get("Subject", ""))
        full = re.sub(r"\s+", " ", fold(subject + "\n" + "\n".join(texts)))

        for pts, title, patterns in KEYWORD_GROUPS.values():
            found = []
            for pat in patterns:
                m = re.search(r"(?<![a-z0-9])" + pat, full)
                if m:
                    found.append(m.group(0).strip())
            if found:
                self.add(cat, title, "Bulunan: " + ", ".join(f'"{w}"' for w in found[:8]), pts)

        forms = [f for p in self.html_parsers for f in p.forms]
        if forms:
            self.add(cat, "E-posta içinde HTML form var",
                     "Hedef: " + ", ".join(short(f or "(boş)", 60) for f in forms[:3])
                     + "\nGerçek kurumlar e-posta içinde form ile bilgi istemez.", 15)
        if sum(p.password_inputs for p in self.html_parsers):
            self.add(cat, "E-posta içinde şifre giriş alanı var", "", 20)

    # -- 5. Ekler ------------------------------------------------------------
    def check_attachments(self):
        cat = "Ekler"
        for fn in self.attachments:
            low = fn.lower().strip()
            parts = low.rsplit(".", 2)
            ext = parts[-1] if len(parts) > 1 else ""
            prev = parts[-2] if len(parts) == 3 else ""
            if "‮" in fn:
                self.add(cat, "Ek adında yön çevirme (RLO) karakteri — uzantı gizleniyor",
                         repr(fn), 25)
            elif ext in DANGEROUS_EXT and prev in DECOY_EXT:
                self.add(cat, "Çift uzantılı tehlikeli ek", f"{fn}  (.{prev} gibi görünen .{ext})", 25)
            elif ext in DANGEROUS_EXT:
                self.add(cat, "Çalıştırılabilir / tehlikeli ek", fn, 25)
            elif ext in MACRO_EXT:
                self.add(cat, "Makro içerebilen Office belgesi", fn, 15)
            elif ext in HTML_EXT:
                self.add(cat, "HTML/SVG ek — sahte giriş sayfası olabilir", fn, 15)
            elif ext in ARCHIVE_EXT:
                self.add(cat, "Sıkıştırılmış ek — içeriği taranamadı", fn, 5)
            else:
                self.add(cat, f"Ek: {fn}")

    # -- 6. (İsteğe bağlı) DNS ------------------------------------------------
    def check_dns(self):
        cat = "DNS"
        try:
            import dns.resolver  # type: ignore
        except ImportError:
            self.add(cat, "DNS kontrolü atlandı: dnspython kurulu değil (pip install dnspython)")
            return
        res = dns.resolver.Resolver()
        res.lifetime = 4
        dom = base_domain(self.from_domain)

        def txt(name):
            try:
                return [b"".join(r.strings).decode(errors="replace") for r in res.resolve(name, "TXT")]
            except Exception:
                return []

        spf = [t for t in txt(dom) if t.lower().startswith("v=spf1")]
        if spf:
            self.add(cat, f"{dom} için SPF kaydı var", short(spf[0], 120), ok=True)
        else:
            self.add(cat, f"{dom} için SPF kaydı bulunamadı", "Alan adı adına herkes e-posta gönderebilir.", 5)
        dmarc = [t for t in txt("_dmarc." + dom) if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            self.add(cat, f"{dom} için DMARC kaydı bulunamadı", "", 5)
        else:
            m = re.search(r"\bp=(\w+)", dmarc[0], re.I)
            pol = m.group(1).lower() if m else "?"
            if pol == "none":
                self.add(cat, "DMARC politikası 'none' (yalnızca izleme)", short(dmarc[0], 120))
            else:
                self.add(cat, f"DMARC politikası '{pol}'", short(dmarc[0], 120), ok=True)

    # -- çalıştır ------------------------------------------------------------
    def run(self) -> dict:
        self.check_authentication()
        self.check_sender()
        self.check_links()
        self.check_content()
        self.check_attachments()
        if self.use_dns and self.from_domain:
            self.check_dns()

        score = min(100, sum(f.points for f in self.findings if not f.ok))
        if score >= 50:
            level, verdict = 2, "YÜKSEK RİSK — büyük olasılıkla phishing"
        elif score >= 20:
            level, verdict = 1, "ŞÜPHELİ — dikkatli olun, bağlantılara tıklamayın"
        else:
            level, verdict = 0, "DÜŞÜK RİSK — belirgin phishing işareti yok"

        ordered = sorted(self.findings, key=lambda f: (f.ok, -f.points))
        return {
            "konu": str(self.msg.get("Subject", "")),
            "gonderen": str(self.msg.get("From", "")),
            "tarih": str(self.msg.get("Date", "")),
            "skor": score,
            "seviye": level,
            "sonuc": verdict,
            "bulgular": [f.to_dict() for f in ordered],
        }


def analyze_file(path, use_dns=False) -> dict:
    with open(path, "rb") as fh:
        msg = email.message_from_binary_file(fh, policy=policy.default)
    rep = EmailAnalyzer(msg, use_dns).run()
    rep["dosya"] = str(path)
    return rep


# =============================================================================
# Çıktı: terminal
# =============================================================================

class Colors:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, text, code):
        return f"\033[{code}m{text}\033[0m" if self.on else text


SEV_COLOR = {"YÜKSEK": "1;31", "ORTA": "33", "DÜŞÜK": "36", "BİLGİ": "90", "TAMAM": "32"}
LEVEL_COLOR = {0: "1;32", 1: "1;33", 2: "1;31"}


def print_report(rep: dict, c: Colors):
    line = "═" * 72
    print(c(line, "90"))
    print(c(f" {rep['dosya']}", "1"))
    print(f" Konu     : {rep['konu']}")
    print(f" Gönderen : {rep['gonderen']}")
    filled = round(rep["skor"] / 5)
    bar = "█" * filled + "░" * (20 - filled)
    col = LEVEL_COLOR[rep["seviye"]]
    print(f" Risk     : {c(bar, col)} {c(str(rep['skor']) + '/100', col)}")
    print(f" Sonuç    : {c(rep['sonuc'], col)}")
    print(c("─" * 72, "90"))
    for f in rep["bulgular"]:
        sev = f["seviye"]
        tag = c(f"[{sev:^6}]", SEV_COLOR[sev])
        pts = f"+{f['puan']:<3}" if f["puan"] else "    "
        print(f" {tag} {pts} {c(f['kategori'] + ':', '90')} {f['baslik']}")
        if f["detay"]:
            for d in f["detay"].splitlines():
                print(c(f"                ↳ {d}", "90"))
    print()


def print_summary(reports, c: Colors):
    print(c("ÖZET", "1"))
    for r in reports:
        col = LEVEL_COLOR[r["seviye"]]
        score = "{:>3}/100".format(r["skor"])
        name = Path(r["dosya"]).name
        label = r["sonuc"].split(" — ")[0]
        print(f"  {c(score, col)}  {name:<35} {c(label, col)}")
    print()


# =============================================================================
# Çıktı: HTML rapor
# =============================================================================

def render_html(reports) -> str:
    esc = html.escape
    level_col = {0: "#1e8e3e", 1: "#e37400", 2: "#d93025"}
    sev_cls = {"YÜKSEK": "high", "ORTA": "mid", "DÜŞÜK": "low", "BİLGİ": "info", "TAMAM": "ok"}
    cards = []
    for r in reports:
        col = level_col[r["seviye"]]
        rows = []
        for f in r["bulgular"]:
            detail = f"<div class='d'>{esc(f['detay']).replace(chr(10), '<br>')}</div>" if f["detay"] else ""
            pts = f"+{f['puan']}" if f["puan"] else ""
            rows.append(
                f"<tr><td><span class='sev {sev_cls[f['seviye']]}'>{esc(f['seviye'])}</span></td>"
                f"<td class='cat'>{esc(f['kategori'])}</td>"
                f"<td><b>{esc(f['baslik'])}</b>{detail}</td><td class='pts'>{pts}</td></tr>")
        cards.append(f"""
<section class="card">
  <div class="head">
    <div class="ring" style="--c:{col};--p:{r['skor']}"><span>{r['skor']}</span></div>
    <div class="meta">
      <h2>{esc(r['konu']) or '(konu yok)'}</h2>
      <p><b>Gönderen:</b> {esc(r['gonderen'])}<br><b>Dosya:</b> {esc(Path(r['dosya']).name)}</p>
      <p class="verdict" style="color:{col}">{esc(r['sonuc'])}</p>
    </div>
  </div>
  <table>{''.join(rows)}</table>
</section>""")

    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Phishing Analiz Raporu</title>
<style>
  :root {{ --bg:#f6f7f9; --fg:#1f2328; --mut:#5f6368; --line:#e3e5e8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); }}
  main {{ max-width:960px; margin:0 auto; padding:32px 20px 60px; }}
  h1 {{ font-size:24px; margin:0 0 4px; }}
  .sub {{ color:var(--mut); margin:0 0 24px; }}
  .card {{ background:#fff; border:1px solid var(--line); border-radius:14px; padding:22px; margin-bottom:22px; }}
  .head {{ display:flex; gap:20px; align-items:center; margin-bottom:14px; }}
  .ring {{ flex:none; width:92px; height:92px; border-radius:50%;
          background:conic-gradient(var(--c) calc(var(--p)*1%), #e8eaed 0);
          display:grid; place-items:center; }}
  .ring span {{ width:72px; height:72px; border-radius:50%; background:#fff; display:grid; place-items:center;
               font-size:26px; font-weight:700; color:var(--c); }}
  .meta h2 {{ font-size:18px; margin:0 0 6px; }}
  .meta p {{ margin:0 0 4px; color:var(--mut); font-size:14px; word-break:break-word; }}
  .meta .verdict {{ font-weight:700; font-size:15px; margin-top:6px; }}
  table {{ width:100%; border-collapse:collapse; }}
  td {{ border-top:1px solid var(--line); padding:9px 8px; vertical-align:top; }}
  td.cat {{ color:var(--mut); white-space:nowrap; font-size:13px; }}
  td.pts {{ text-align:right; font-weight:700; white-space:nowrap; }}
  .d {{ color:var(--mut); font-size:13px; margin-top:2px; font-family:ui-monospace,Consolas,monospace; word-break:break-all; }}
  .sev {{ display:inline-block; min-width:64px; text-align:center; font-size:11px; font-weight:700;
         padding:2px 6px; border-radius:6px; }}
  .high {{ background:#fce8e6; color:#c5221f; }} .mid {{ background:#fef7e0; color:#b06000; }}
  .low {{ background:#e8f0fe; color:#1967d2; }} .info {{ background:#f1f3f4; color:#5f6368; }}
  .ok {{ background:#e6f4ea; color:#137333; }}
  .legend {{ color:var(--mut); font-size:13px; }}
</style></head>
<body><main>
<h1>Phishing E-posta Analiz Raporu</h1>
<p class="sub">{len(reports)} e-posta incelendi · Skor: 0–19 düşük risk, 20–49 şüpheli, 50+ yüksek risk</p>
{''.join(cards)}
<p class="legend">Bu rapor sezgisel (heuristic) kurallarla üretilmiştir; kesin hüküm değil, karar desteğidir.</p>
</main></body></html>"""


# =============================================================================
# Komut satırı
# =============================================================================

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Phishing e-posta tespit aracı — .eml dosyalarını analiz eder.")
    ap.add_argument("paths", nargs="+", help=".eml dosyaları veya .eml içeren klasörler")
    ap.add_argument("--json", action="store_true", help="sonuçları JSON olarak yazdır")
    ap.add_argument("--html", metavar="DOSYA", help="HTML rapor dosyası oluştur")
    ap.add_argument("--dns", action="store_true",
                    help="gönderen alanının SPF/DMARC kayıtlarını DNS'ten sorgula (dnspython gerekir)")
    ap.add_argument("--no-color", action="store_true", help="renkli çıktıyı kapat")
    args = ap.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    if os.name == "nt":
        os.system("")  # Windows konsolunda ANSI renklerini etkinleştirir

    files = []
    for p in args.paths:
        P = Path(p)
        if P.is_dir():
            files += sorted(P.glob("*.eml"))
        elif P.is_file():
            files.append(P)
        else:
            print(f"Bulunamadı: {p}", file=sys.stderr)
    if not files:
        print("Analiz edilecek .eml dosyası yok.", file=sys.stderr)
        return 3

    reports = []
    for f in files:
        try:
            reports.append(analyze_file(f, args.dns))
        except Exception as e:  # bozuk dosya tüm çalışmayı durdurmasın
            print(f"Hata ({f}): {e}", file=sys.stderr)
    if not reports:
        return 3

    if args.json:
        print(json.dumps(reports, ensure_ascii=False, indent=2))
    else:
        c = Colors(not args.no_color and sys.stdout.isatty())
        for r in reports:
            print_report(r, c)
        if len(reports) > 1:
            print_summary(reports, c)

    if args.html:
        Path(args.html).write_text(render_html(reports), encoding="utf-8")
        print(f"HTML rapor yazıldı: {args.html}", file=sys.stderr if args.json else sys.stdout)

    # Çıkış kodu: 0 = düşük risk, 1 = şüpheli, 2 = yüksek risk
    return max(r["seviye"] for r in reports)


if __name__ == "__main__":
    sys.exit(main())
