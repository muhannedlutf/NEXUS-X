#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
محرك توليد قوائم كلمات المرور (Wordlist Generator Engine)
يدعم:
1. النمط المخصص الذكي (CUPP Style Targeted Profiling): توليد كلمات بناءً على بيانات الهدف.
2. نمط القوة الغاشمة والأقنعة (Crunch Style Brute-Force & Mask).
3. تقنيات التبديل الهجائي (Leetspeak Substitutions).
4. المعاينة السريعة والتصدير المباشر لملفات نصية.
"""

import itertools
import string
from typing import List, Dict, Set, Iterator, Tuple

# جدول التبديل الشائع (Leetspeak Map)
LEET_MAP = {
    'a': ['@', '4'],
    'A': ['@', '4'],
    'e': ['3'],
    'E': ['3'],
    'i': ['1', '!', '|'],
    'I': ['1', '!', '|'],
    'o': ['0'],
    'O': ['0'],
    's': ['$', '5'],
    'S': ['$', '5'],
    't': ['7'],
    'T': ['7'],
    'b': ['8'],
    'B': ['8']
}

COMMON_SUFFIXES = [
    '', '1', '12', '123', '1234', '12345', '123456',
    '!', '@', '#', '$',
    '!@#', '007', '2024', '2025', '2026', '777'
]

def generate_leet_variants(word: str, max_variants: int = 16) -> Set[str]:
    """توليد نسخ بدائل Leetspeak للكلمة"""
    if not word:
        return set()
    variants = {word}
    
    # تحويل الحروف القابلة للاستبدال
    indices = [i for i, ch in enumerate(word) if ch in LEET_MAP]
    if not indices:
        return variants

    # تجربة تبديل الحروف
    for i in indices[:4]:  # حصر التباديل لتجنب التضخم
        new_variants = set()
        for v in variants:
            for rep in LEET_MAP.get(v[i], []):
                new_word = v[:i] + rep + v[i+1:]
                new_variants.add(new_word)
        variants.update(new_variants)
        if len(variants) >= max_variants:
            break
            
    return set(list(variants)[:max_variants])

def generate_targeted_wordlist(profile: Dict[str, str],
                               min_len: int = 4,
                               max_len: int = 25,
                               use_leet: bool = True,
                               add_years: bool = True,
                               limit: int = 50000) -> List[str]:
    """
    توليد قائمة كلمات مرور موجهة استناداً إلى بيانات الضحية/المستخدم
    profile: {
        'name': '...',
        'surname': '...',
        'nick': '...',
        'company': '...',
        'date': '2024',
        'keywords': 'word1, word2',
        'specials': '!@#$'
    }
    """
    raw_words = set()
    
    for key in ['name', 'firstname', 'surname', 'nick', 'company']:
        val = profile.get(key, '').strip()
        if val:
            raw_words.add(val)
            
    extra = profile.get('keywords', '')
    if isinstance(extra, (list, tuple, set)):
        extra_list = [str(x) for x in extra]
    else:
        extra_list = str(extra).replace(',', ' ').split()
    for w in extra_list:
        w_clean = w.strip()
        if w_clean:
            raw_words.add(w_clean)

    dates_raw = profile.get('dates', profile.get('years', ''))
    if isinstance(dates_raw, (list, tuple, set)):
        dates = [str(x) for x in dates_raw]
    else:
        dates = str(dates_raw).replace(',', ' ').split()
    if not dates and add_years:
        dates = ['2023', '2024', '2025', '2026']

    specials = profile.get('specials', '!@#$')
    spec_chars = [c for c in specials if c.strip()]
    if not spec_chars:
        spec_chars = ['!', '@', '#']

    # 1. القواعد الأساسية للكلمات
    base_variants = set()
    for w in raw_words:
        base_variants.add(w.lower())
        base_variants.add(w.upper())
        base_variants.add(w.capitalize())
        if len(w) > 2:
            base_variants.add(w[::-1])  # معكوس الكلمة

    # إضافة نسخ Leet إذا طُلبت
    if use_leet:
        leet_set = set()
        for w in base_variants:
            leet_set.update(generate_leet_variants(w))
        base_variants.update(leet_set)

    # 2. بناء التوافيق
    results = set()
    
    # كلمات مفردة
    for b in base_variants:
        if min_len <= len(b) <= max_len:
            results.add(b)

    # كلمة + سنة
    for b in base_variants:
        for d in dates:
            d_clean = d.strip()
            if not d_clean:
                continue
            cand1 = f"{b}{d_clean}"
            cand2 = f"{d_clean}{b}"
            if min_len <= len(cand1) <= max_len: results.add(cand1)
            if min_len <= len(cand2) <= max_len: results.add(cand2)
            
            # كلمة + رمز + سنة
            for s in spec_chars:
                cand3 = f"{b}{s}{d_clean}"
                if min_len <= len(cand3) <= max_len: results.add(cand3)

    # كلمة + لواحق شائعة
    for b in base_variants:
        for sfx in COMMON_SUFFIXES:
            cand = f"{b}{sfx}"
            if min_len <= len(cand) <= max_len:
                results.add(cand)

    # دمج كلمتين
    if len(raw_words) >= 2:
        bases_list = list(base_variants)[:30]
        for w1, w2 in itertools.permutations(bases_list, 2):
            if len(w1) + len(w2) <= max_len:
                results.add(f"{w1}{w2}")
                for s in spec_chars[:2]:
                    c = f"{w1}{s}{w2}"
                    if min_len <= len(c) <= max_len:
                        results.add(c)
            if len(results) >= limit:
                break

    sorted_res = sorted(list(results), key=lambda x: (len(x), x))
    return sorted_res[:limit]

def generate_mask_wordlist(charset: str, length: int, prefix: str = "", suffix: str = "", limit: int = 50000) -> Iterator[str]:
    """توليد كلمات بقوة غاشمة أو نمط قناع محدد (Crunch style)"""
    if not charset:
        charset = string.ascii_lowercase + string.digits
    
    count = 0
    for combo in itertools.product(charset, repeat=length):
        word = prefix + "".join(combo) + suffix
        yield word
        count += 1
        if count >= limit:
            break

def estimate_wordlist_size(charset_len: int, length: int) -> Tuple[int, str]:
    """حساب تقديري لعدد الكلمات وحجم الملف المتوقع"""
    total = charset_len ** length
    approx_bytes = total * (length + 2)  # +2 لـ \r\n
    if approx_bytes < 1024:
        sz_str = f"{approx_bytes} بايت"
    elif approx_bytes < 1024 * 1024:
        sz_str = f"{approx_bytes / 1024:.1f} KB"
    elif approx_bytes < 1024 * 1024 * 1024:
        sz_str = f"{approx_bytes / (1024 * 1024):.1f} MB"
    else:
        sz_str = f"{approx_bytes / (1024 * 1024 * 1024):.2f} GB"
    return total, sz_str

def save_wordlist_to_file(words: List[str], file_path: str) -> int:
    """حفظ قائمة كلمات المرور في ملف نصي"""
    with open(file_path, 'w', encoding='utf-8', errors='ignore') as f:
        for w in words:
            f.write(f"{w}\n")
    return len(words)
