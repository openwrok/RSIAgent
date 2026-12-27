#!/usr/bin/env python3
"""Gate for plan prose. Standard library only. Checks two plan documents and one base document.

The documents, the config, and the exceptions are private files given by path. CI runs the unit
tests only.

Rules:
  R1  pointer words (text that points elsewhere instead of saying it)
  R2  numbered ids have a definition line, and referenced items of an id exist
  R3  referenced section numbers and base-document line numbers exist
  R4  banned words
  R5  acceptance ids have a definition row in the second plan
  R6  file:line references exist at the baseline commit
  R7  retired wording
  R8  error codes named in the second plan are in the error code table or its exception list
  R0  the exceptions file itself (unreadable, malformed, missing reason, stale entry)

Exit status: 0 no hits, 1 at least one hit, 2 the check could not run (bad arguments, config, or
input). Word lists, id families, document labels, and retired wording come from --config (TOML, see
the sample in the unit tests); none is built in. A legitimate historical mention is registered in the
--exceptions file by (rule, file, sha256 of the line, token); rules are not relaxed for it.

By default only the document label, line number, and rule of a hit are printed, so that a log does
not keep private text. --show-text adds the matched text; --json writes everything to a file.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib

CN = "〇一二三四五六七八九十"
CIRCLED = "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳"


class ConfigError(ValueError):
    """A problem with the config or the inputs. The message holds key names, never values."""


# table -> (required keys, optional keys)
CONFIG_KEYS = {
    "labels": (("first", "second", "base", "base_column", "columns"), ()),
    "families": (("numbered", "acceptance", "decision", "row_item"), ("extra_patterns",)),
    "words": (("pointer", "banned", "single", "listing"), ("banned_skip",)),
}


def require(ok, key, what):
    if not ok:
        raise ConfigError(f"config: {key} {what}")


def strings(value, key):
    require(isinstance(value, list) and value and all(isinstance(x, str) and x.strip() for x in value),
            key, "must be a non-empty list of non-empty strings")


def validate_config(raw):
    require(not set(raw) - set(CONFIG_KEYS) - {"retired"}, "top level", "has an unknown table")
    for table, (needed, optional) in CONFIG_KEYS.items():
        require(isinstance(raw.get(table), dict), table, "table is missing")
        require(not set(needed) - set(raw[table]), table, "lacks a required key")
        require(not set(raw[table]) - set(needed) - set(optional), table, "has an unknown key")
    lab, fam, words = raw["labels"], raw["families"], raw["words"]
    labels = [lab["first"], lab["second"], lab["base"]]
    strings(labels, "labels.first/second/base")
    require(len(set(labels)) == 3, "labels.first/second/base", "must differ from each other")
    strings(lab["base_column"], "labels.base_column")
    require(isinstance(lab["columns"], dict) and all(v in labels for v in lab["columns"].values()),
            "labels.columns", "must map header text to one of the labels")
    for key in ("numbered", "acceptance", "row_item"):
        strings(fam[key], f"families.{key}")
    strings([fam["decision"]], "families.decision")
    if fam.get("extra_patterns"):
        strings(fam["extra_patterns"], "families.extra_patterns")
    strings(words["pointer"], "words.pointer")
    strings(words["banned"], "words.banned")
    skips = words.get("banned_skip", {})
    require(isinstance(skips, dict), "words.banned_skip", "must be a table")
    for word, wholes in skips.items():
        strings(wholes, "words.banned_skip")
        require(all(word in w and w != word for w in wholes), "words.banned_skip",
                "entries must contain the word and be longer than it")
    single = words["single"]
    require(isinstance(single, list) and single and all(isinstance(r, dict) for r in single),
            "words.single", "must be a non-empty list of tables")
    for rule in single:
        strings([rule.get("char"), rule.get("why")], "words.single.char/why")
        require(all(isinstance(w, str) and rule["char"] in w and w != rule["char"] for w in rule.get("skip", [])),
                "words.single.skip", "entries must contain the word and be longer than it")
    listing = words["listing"]
    require(isinstance(listing, dict), "words.listing", "must be a table")
    strings([listing.get("char"), listing.get("why")], "words.listing.char/why")
    require(all(isinstance(listing.get(k), str) for k in ("before_skip", "after_skip")),
            "words.listing.before_skip/after_skip", "must be strings")
    retired = raw.get("retired")
    require(isinstance(retired, list) and retired and all(isinstance(r, dict) for r in retired),
            "retired", "must be a non-empty list of tables")
    for item in retired:
        strings([item.get("name"), item.get("pattern")], "retired.name/pattern")
        require(not re.compile(item["pattern"]).search(""), "retired.pattern", "must not match empty text")


class Config:
    """The config keys are those of CONFIG_KEYS and [[retired]]; see the sample in the unit tests."""

    def __init__(self, raw):
        validate_config(raw)
        lab, fam, words = raw["labels"], raw["families"], raw["words"]
        self.first, self.second, self.base = lab["first"], lab["second"], lab["base"]
        self.base_column = tuple(lab["base_column"])  # a header with all of these marks a base-document column
        self.columns = dict(lab["columns"])  # header text -> document label
        self.numbered = fam["numbered"]
        self.acceptance = fam["acceptance"]
        self.decision = fam["decision"]
        self.row_item = fam["row_item"]
        self.extra_ids = fam.get("extra_patterns", [])
        self.pointer = words["pointer"]
        self.banned = words["banned"]
        self.banned_skip = words.get("banned_skip", {})  # word -> longer words that are fine
        self.single = words["single"]  # [{char, why, skip=[...]}]
        self.listing = words["listing"]  # {char, why, before_skip, after_skip, after_text_skip}
        self.retired = [(x["name"], x["pattern"]) for x in raw["retired"]]
        ext = "|".join(self.extra_ids)
        prefixes = "|".join(map(re.escape, self.numbered + self.acceptance))
        alt = rf"(?:{prefixes})-\d+[a-z]?" + (f"|{ext}" if ext else "")
        self.def_rx = re.compile(r"^(?:\|\s*|#{2,6}\s+|- |\s*)?\**`?(" + alt + r")(?![\d～~])")


def load_config(path):
    with open(path, "rb") as fh:
        return Config(tomllib.load(fh))


def sha(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def excerpt(line, start, end, width=45):
    return line[max(0, start - width): end + width].replace("\n", " ")


# Full-width digits, Latin letters, and hyphen look-alikes are matched as ASCII (one character each).
FOLD = {c: c - 0xFEE0 for first, last in ((0xFF10, 0xFF19), (0xFF21, 0xFF3A), (0xFF41, 0xFF5A))
        for c in range(first, last + 1)}
FOLD.update(dict.fromkeys((0xFF0D, 0x2010, 0x2011), "-"))


class Doc:
    def __init__(self, key, text):
        self.key = key
        self.raw = text.split("\n")  # exceptions are keyed by the hash of the line as written
        self.lines = text.translate(FOLD).split("\n")
        self.headings = []  # (line_no, level, title)
        fence = False
        for no, line in enumerate(self.lines, 1):
            if line.startswith("```"):
                fence = not fence
                continue
            m = None if fence else re.match(r"^(#{1,6})\s+(.*)", line)
            if m:
                self.headings.append((no, len(m.group(1)), m.group(2)))
        self.sections = {}  # number -> (first, last)
        for i, (no, level, title) in enumerate(self.headings):
            num = heading_number(title)
            if num is None:
                continue
            end = len(self.lines)
            for no2, level2, _ in self.headings[i + 1:]:
                if level2 <= level:
                    end = no2 - 1
                    break
            self.sections.setdefault(num, (no, end))

    def find_section(self, num):
        if num in self.sections:
            return self.sections[num]
        # "§3" can name a heading numbered with a Chinese numeral
        if num.isdigit() and 0 < int(num) <= 20:
            return self.sections.get(to_cn(int(num)))
        return None


def to_cn(n):
    if n <= 10:
        return CN[n]
    if n < 20:
        return "十" + CN[n - 10]
    return "二十"


def heading_number(title):
    m = re.match(r"(?:附录\s*)?([A-Z])[　\s]", title) if title.startswith("附录") else None
    if m:
        return "附录" + m.group(1)
    m = re.match(rf"([{CN}]+(?:\.\d+)*)(?=[、\s.]|$)", title)
    if m:
        return m.group(1)
    m = re.match(r"([A-Z]\d{1,3}(?:\.\d+)*|\d+(?:\.\d+)*)(?=[.、\s　：:]|$)", title)
    return m.group(1) if m else None


class Report:
    def __init__(self, docs=()):
        self.raw = {doc.key: doc.raw for doc in docs}
        self.hits = []
        self.advisories = []
        self.stats = {}

    def hit(self, rule, doc, line_no, line, start, end, token, why):
        self.hits.append({"rule": rule, "file": doc, "line": line_no, "token": token, "why": why,
                          "excerpt": excerpt(line, start, end),
                          "sha256": sha(self.raw[doc][line_no - 1])})


def each_line(docs):
    for doc in docs:
        for no, line in enumerate(doc.lines, 1):
            yield doc, no, line


# ---------------------------------------------------------------- R1 / R7
def r1_r7(cfg, docs, rep):
    for doc, no, line in each_line(docs):
        for word in cfg.pointer:
            for m in re.finditer(re.escape(word), line):
                rep.hit("R1", doc.key, no, line, m.start(), m.end(), word, "pointer word")
        for name, pattern in cfg.retired:
            for m in re.finditer(pattern, line):
                rep.hit("R7", doc.key, no, line, m.start(), m.end(), m.group(0), name)


# ---------------------------------------------------------------- R4
def inside(line, i, j, wholes):
    """Whether line[i:j] lies inside one of the longer words."""
    for whole in wholes:
        start = line.find(whole, max(0, i - len(whole) + 1))
        while 0 <= start <= i:
            if start + len(whole) >= j:
                return True
            start = line.find(whole, start + 1)
    return False


def r4_words(cfg, docs, rep):
    for doc, no, line in each_line(docs):
        for word in cfg.banned:
            for m in re.finditer(re.escape(word), line):
                if inside(line, m.start(), m.end(), cfg.banned_skip.get(word, [])):
                    continue
                rep.hit("R4", doc.key, no, line, m.start(), m.end(), word, "banned word")
        for rule in cfg.single:
            for m in re.finditer(re.escape(rule["char"]), line):
                if inside(line, m.start(), m.end(), rule.get("skip", [])):
                    continue
                rep.hit("R4", doc.key, no, line, m.start(), m.end(), rule["char"], rule["why"])
        if cfg.listing:
            for m in re.finditer(re.escape(cfg.listing["char"]), line):
                if is_listing_end(cfg.listing, line, m.start()):
                    rep.hit("R4", doc.key, no, line, m.start(), m.end(), cfg.listing["char"], cfg.listing["why"])


def is_listing_end(rule, line, i):
    before, after = line[i - 1:i], line[i + 1:i + 2]
    if before and before in rule["before_skip"]:
        return False
    if after and after in rule["after_skip"]:
        return False
    return not any(line.startswith(t, i + 1) for t in rule.get("after_text_skip", []))


# ---------------------------------------------------------------- R2
def collect_definitions(cfg, docs):
    ids = set()
    for doc, _, line in each_line(docs):
        m = cfg.def_rx.match(line)
        if m:
            base = m.group(1)
            ids.add(base)
            ids.update(re.findall(re.escape(base) + r"[a-z](?![a-z])", line))
    return ids


def is_defined(ids, key):
    return key in ids or re.sub(r"[a-z]$", "", key) in ids or any(key + c in ids for c in "abc")


def decision_blocks(cfg, docs):
    fam = re.escape(cfg.decision)
    blocks = {}
    for doc in docs:
        cur = None
        for no, line in enumerate(doc.lines, 1):
            m = re.match(r"^(?:\*\*|#{3,6}\s+\**)(" + fam + r"-\d+)(?!\d)", line)
            if m:
                cur = m.group(1)
                blocks[cur] = {"doc": doc.key, "first": no, "lines": [line]}
                continue
            if re.match(r"^#{1,6}\s", line) or re.match(r"^\|\s*\**" + fam + r"-\d+", line):
                cur = None
                t = re.match(r"^\|\s*\**(" + fam + r"-\d+)", line)
                if t:
                    blocks.setdefault(t.group(1), {"doc": doc.key, "first": no, "lines": [line]})
                continue
            if cur:
                blocks[cur]["lines"].append(line)
    return blocks


def items_of(lines):
    """Item number -> text: "item N" bold leads and the least indented "N." list; else circled or (N) marks."""
    named = {int(m.group(1)): "\n".join(lines[i:]) for i, l in enumerate(lines)
             if (m := re.match(r"^\s*(?:- )?\*\*第\s*(\d{1,2})\s*[项条款]", l))}
    numbered = [(len(m.group(1)), int(m.group(2)), idx) for idx, l in enumerate(lines)
                if (m := re.match(r"^(\s*)(?:[-*] )?(\d+)[.．、]\s", l))]
    out = {}
    if numbered:
        low = min(n[0] for n in numbered)
        top = [n for n in numbered if n[0] == low]
        for k, (_, num, idx) in enumerate(top):
            end = top[k + 1][2] if k + 1 < len(top) else len(lines)
            out[num] = out.get(num, "") + "\n".join(lines[idx:end])
        return {**out, **named}
    out.update(named)
    text = "\n".join(lines)
    for num, ch in enumerate(CIRCLED, 1):
        if ch in text:
            out[num] = text[text.index(ch):]
    for m in re.finditer(r"[（(](\d{1,2})[)）]", text):
        out.setdefault(int(m.group(1)), text[m.start():])
    for m in re.finditer(r"第\s*(\d{1,2})\s*[款项条]　", text):
        out.setdefault(int(m.group(1)), text[m.start():])
    return out


NUMERAL = r"(?:\d{1,2}|[" + CIRCLED + r"]|[一二三四五六七八九]?十[一二三四五六七八九]?|[一二三四五六七八九])"
ORD = r"第\s*(" + NUMERAL + r"(?:\s*(?:[、～~-]|至|与|和)\s*(?:第\s*)?" + NUMERAL + r")*)\s*([项条款点步])"
TOKEN_RX = re.compile(NUMERAL)
# The second number of a range written without repeating the prefix, as in "X-1~9".
TAIL_RX = re.compile(r"`?\s*[～~]\s*(\d+)(?![\d.A-Za-z-])")


def number(token):
    if token in CIRCLED:
        return CIRCLED.index(token) + 1
    if token.isdigit():
        return int(token)
    tens, ten, ones = token.partition("十")
    if not ten:
        return CN.index(token)
    return (CN.index(tens) if tens else 1) * 10 + (CN.index(ones) if ones else 0)


def ordinals(text):
    return [number(token) for token in TOKEN_RX.findall(text)]


def r2(cfg, docs, rep):
    ids = collect_definitions(cfg, docs)
    pats = [re.compile(r"(?<![A-Za-z0-9_])" + re.escape(f) + r"-(\d+)(?![\d])") for f in cfg.numbered]
    extra = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(cfg.extra_ids) + r")(?![\d])") if cfg.extra_ids else None
    total = 0
    for doc, no, line in each_line(docs):
        for fam, pat in zip(cfg.numbered, pats):
            for m in pat.finditer(line):
                total += 1
                if not is_defined(ids, f"{fam}-{m.group(1)}"):
                    rep.hit("R2", doc.key, no, line, m.start(), m.end(), m.group(0), "the id has no definition line")
                tail = TAIL_RX.match(line, m.end())
                if tail and not is_defined(ids, f"{fam}-{tail.group(1)}"):
                    rep.hit("R2", doc.key, no, line, m.start(), tail.end(), f"{fam}-{tail.group(1)}", "the id has no definition line")
        for m in (extra.finditer(line) if extra else ()):
            total += 1
            if not is_defined(ids, m.group(1)):
                rep.hit("R2", doc.key, no, line, m.start(), m.end(), m.group(1), "the id has no definition line")
    rep.stats["R2_number_refs"] = total

    blocks = decision_blocks(cfg, docs)
    checked = 0
    # decision id, item N, optional sub-item letter
    rx = re.compile(r"(?<![A-Za-z0-9_])(" + re.escape(cfg.decision) + r"-\d+)`?(?:\s*的)?\s*" + ORD + r"(\s*[（(]([a-z])[)）])?")
    heads = "|".join(map(re.escape, cfg.acceptance + cfg.row_item))
    alt = rf"(?:{heads})-\d+[a-z]?" + ("|" + "|".join(cfg.extra_ids) if cfg.extra_ids else "")
    acc = re.compile(r"(?<![A-Za-z0-9_])(" + alt + r")`?(?:\s*的)?\s*第\s*[（(](\d{1,2})[)）]\s*[项条款点步]")
    rows = {}
    for doc, _, line in each_line(docs):
        m = cfg.def_rx.match(line)
        if m and line.startswith("|"):
            rows.setdefault(m.group(1), []).append(line)
    for doc, no, line in each_line(docs):
        for m in rx.finditer(line):
            target = blocks.get(m.group(1))
            if not target:
                continue
            items = items_of(target["lines"])
            body = "\n".join(target["lines"])
            for n, token in zip(ordinals(m.group(2)), TOKEN_RX.findall(m.group(2))):
                checked += 1
                if token in CIRCLED:  # a circled step inside the text, not a numbered item
                    if token not in body:
                        rep.hit("R2", doc.key, no, line, m.start(), m.end(), m.group(0),
                                f"{m.group(1)} has no {token}")
                elif n not in items:
                    rep.hit("R2", doc.key, no, line, m.start(), m.end(), m.group(0),
                            f"{m.group(1)} has no item {n} (found {sorted(items) or 'none'})")
                elif m.group(5) and not re.search(r"[（(]" + m.group(5) + r"[)）]", items[n]):
                    rep.hit("R2", doc.key, no, line, m.start(), m.end(), m.group(0),
                            f"item {n} of {m.group(1)} has no ({m.group(5)})")
        for m in acc.finditer(line):
            checked += 1
            target = rows.get(m.group(1), [])
            if not any(re.search(r"[（(]" + m.group(2) + r"[)）]|" + (CIRCLED[int(m.group(2)) - 1] if 0 < int(m.group(2)) <= 20 else "x^"), r) for r in target):
                rep.hit("R2", doc.key, no, line, m.start(), m.end(), m.group(0), "the acceptance row has no such number")
    # "item N of this decision" refers to the decision block it stands in
    for num, block in blocks.items():
        doc = next(d for d in docs if d.key == block["doc"])
        items = items_of(block["lines"])
        for off, line in enumerate(block["lines"]):
            for m in re.finditer(r"本条\s*" + ORD, line):
                for n in ordinals(m.group(1)):
                    checked += 1
                    if n not in items:
                        rep.hit("R2", doc.key, block["first"] + off, line, m.start(), m.end(), m.group(0),
                                f"the enclosing {num} has no item {n}")
    rep.stats["R2_ordinal_refs"] = checked


# ---------------------------------------------------------------- R3
SEC_NUM = rf"(附录\s*[A-Z]|[{CN}]+(?:\.\d+)*|[A-Z]\d+(?:\.\d+)*|\d+(?:\.\d+)*)"
SEC_RX = re.compile(r"§\s*" + SEC_NUM)
LREF_RX = re.compile(r"(?<![A-Za-z0-9_])L(\d{2,})(?:\s*[-～~–]\s*L?(\d+))?(?![A-Za-z0-9_])")
JOINER_RX = re.compile(r"^(?:[\s、，,～~\-/与和及]|至|（L[^）]*）|〔L[^〕]*〕|第\s*\d+(?:[、～]\d+)*\s*[项条款点步]|“[^”]{1,6}”|\s[A-F](?![A-Za-z]))*$")


def resolve_sections(cfg, line, columns):
    """Return [(match, qualifier)]; the qualifier is a document label or None."""
    labels = "|".join(map(re.escape, (cfg.first, cfg.second, cfg.base)))
    qual = re.compile(r"(?<![\d.])(" + labels + r")`?\s*(?:的\s*)?$")
    out, prev_end, prev_q = [], None, None
    for m in SEC_RX.finditer(line):
        q = None
        mm = qual.search(line[max(0, m.start() - 14):m.start()])
        if mm:
            q = mm.group(1)
        elif prev_end is not None and JOINER_RX.match(line[prev_end:m.start()]):
            q = prev_q
        else:
            q = next((cq for a, b, cq in columns if a <= m.start() < b), None)
        out.append((m, q))
        prev_end, prev_q = m.end(), q
    return out


def column_qualifiers(cfg, doc):
    """A table header can say which document a column refers to. Line number -> [(start, end, label)]."""
    out, header = {}, None
    for no, line in enumerate(doc.lines, 1):
        if not line.startswith("|"):
            header = None
            continue
        bars = [i for i, c in enumerate(line) if c == "|" and line[i - 1:i] != "\\"]
        if header is None:
            cells = [line[x + 1:y] for x, y in zip(bars, bars[1:])]
            header = {}
            for i, cell in enumerate(cells):
                if all(t in cell for t in cfg.base_column):
                    header[i] = cfg.base
                else:
                    for text, label in cfg.columns.items():
                        if text in cell:
                            header[i] = label
            continue
        out[no] = [(bars[i], bars[i + 1], q) for i, q in header.items() if i + 1 < len(bars)]
    return out


def section_max_item(doc, rng):
    best = set()
    for line in doc.lines[rng[0] - 1:rng[1]]:
        m = re.match(r"^\s*(?:[-*] )?\**(\d{1,2})[.．、]\s?", line)
        if m:
            best.add(int(m.group(1)))
        m = re.match(r"^\|\s*(\d{1,2})\s*\|", line)
        if m:
            best.add(int(m.group(1)))
        for m in re.finditer(r"^\s*(?:- )?\*\*第\s*(\d{1,2})\s*款", line):
            best.add(int(m.group(1)))
    return best


def plain(s):
    return re.sub(r"[`*\s]", "", s)


def r3(cfg, docs, base, rep):
    by_key = {d.key: d for d in docs}
    n_sec = n_l = n_item = n_quote = 0
    columns = {d.key: column_qualifiers(cfg, d) for d in docs}
    for doc, no, line in each_line(docs):
        resolved = resolve_sections(cfg, line, columns[doc.key].get(no, []))
        for m, q in resolved:
            num = re.sub(r"\s", "", m.group(1))
            n_sec += 1
            targets = []
            if q:
                targets = [base if q == cfg.base else by_key[q]]
            else:
                cn = num[0] in CN or num.startswith("附录")
                if cn:
                    targets = [doc] + [d for d in docs if d is not doc]
                else:
                    targets = [by_key[cfg.second]]
                    if num[0].isalpha():
                        targets.append(base)
            found = next(((t, t.find_section(num)) for t in targets if t.find_section(num)), None)
            if not found and not q and base.find_section(num):
                start = max([line.rfind(c, 0, m.start()) for c in "。；|"] + [0])
                if cfg.base in line[start:m.start()]:
                    # The clause already names the base document: resolve there and list it for a person.
                    rep.advisories.append({"rule": "R3", "file": doc.key, "line": no, "token": m.group(0),
                                           "why": "no label right before the section number; taken from the base label in the same clause",
                                           "excerpt": excerpt(line, m.start(), m.end())})
                    found = (base, base.find_section(num))
            if not found:
                where = q or "/".join(t.key for t in targets)
                extra = "" if q or not base.find_section(num) else " (the base document has it, but no base label is written)"
                rep.hit("R3", doc.key, no, line, m.start(), m.end(), m.group(0), f"no such section in {where}{extra}")
                continue
            target, rng = found
            tail = re.match(r"\s*[～~]\s*(\d+(?:\.\d+)*)(?![\d.]*\s*[个项条次处种行款%天周人])", line[m.end():])
            if tail and tail.group(1).count(".") == num.count(".") and not any(
                    t.find_section(tail.group(1)) for t in targets):
                rep.hit("R3", doc.key, no, line, m.start(), m.end() + tail.end(), "§" + tail.group(1),
                        "no such section")
            item = re.match(r"\s*(?:“[^”]{1,4}”)?\s*" + ORD, line[m.end():])
            if item:
                have = section_max_item(target, rng)
                for n in ordinals(item.group(1)):
                    n_item += 1
                    if n not in have:
                        rep.hit("R3", doc.key, no, line, m.start(), m.end() + item.end(),
                                m.group(0) + item.group(0),
                                f"{target.key} §{num} has no item {n} (highest found {max(have) if have else 'none'})")
            # "§X (L123)": the line numbers must lie inside that section
            par = re.match(r"\s*[（(〔]\s*(?:" + re.escape(cfg.base) + r"\s*)?(L\d[^）)〕]*)[）)〕]", line[m.end():])
            if par:
                if target is not base and base.find_section(num):
                    rng_v = base.find_section(num)
                else:
                    rng_v = rng if target is base else None
                if rng_v:
                    for lm in LREF_RX.finditer(par.group(1)):
                        a = int(lm.group(1))
                        if not rng_v[0] <= a <= rng_v[1]:
                            rep.hit("R3", doc.key, no, line, m.start(), m.end() + par.end(), f"§{num} L{a}",
                                    f"base §{num} spans lines {rng_v[0]}-{rng_v[1]}; L{a} is outside")
        for m in LREF_RX.finditer(line):
            a = int(m.group(1))
            b = a
            if m.group(2):
                tail = m.group(2)
                b = int(tail) if len(tail) >= len(m.group(1)) else int(m.group(1)[:-len(tail)] + tail)
            n_l += 1
            if not 1 <= a <= b <= len(base.lines):
                rep.hit("R3", doc.key, no, line, m.start(), m.end(), m.group(0), "base line number out of range or reversed")
                continue
            # Quoted text right after the line number must appear near that line.
            q = re.match(r"\s*(?:的)?“([^”]{2,60})”", line[m.end():])
            if q:
                n_quote += 1
                window = plain("".join(base.lines[max(0, a - 3):b + 2]))
                parts = [p for p in re.split(r"…+|\.\.\.", plain(q.group(1))) if p]
                if not all(p in window for p in parts):
                    rep.hit("R3", doc.key, no, line, m.start(), m.end() + q.end(), m.group(0),
                            "the quoted text is not near that base line (+-2)")
    rep.stats.update(R3_section_refs=n_sec, R3_item_refs=n_item, R3_line_refs=n_l, R3_quotes=n_quote)


# ---------------------------------------------------------------- R5
DEF_ROW_RX = re.compile(r"\s*(?:\||#|(?:- )?\*\*)")
def r5(cfg, docs, rep):
    # A definition row is a table row, a heading, or a bold lead; a mention that starts a line is not one.
    rows = Doc(cfg.second, "\n".join(line for d in docs if d.key == cfg.second for line in d.lines
                                     if DEF_ROW_RX.match(line)))
    ids = collect_definitions(cfg, [rows])
    rx = re.compile(r"(?<![A-Za-z0-9_])((?:" + "|".join(map(re.escape, cfg.acceptance)) + r")-\d+[a-z]?)(?![\d])")
    total = 0
    for doc, no, line in each_line(docs):
        for m in rx.finditer(line):
            total += 1
            if not is_defined(ids, m.group(1)):
                rep.hit("R5", doc.key, no, line, m.start(), m.end(), m.group(1), f"no definition row in {cfg.second}")
            tail = TAIL_RX.match(line, m.end())
            if tail:
                key = m.group(1).rsplit("-", 1)[0] + "-" + tail.group(1)
                if not is_defined(ids, key):
                    rep.hit("R5", doc.key, no, line, m.start(), tail.end(), key, f"no definition row in {cfg.second}")
    rep.stats["R5_acceptance_refs"] = total


# ---------------------------------------------------------------- R6
EXT = r"(?:rs|py|sql|toml|yml|yaml|json|jsonl|md|mjs|js|ts|tsx|sh|txt|lock|gitignore|c|h|go|proto|css|html|ini|cfg|csv)"
NAME_RX = re.compile(r"(?<![A-Za-z0-9_\-./])((?:[A-Za-z0-9_\-.*]+/)*[A-Za-z0-9_\-*]*\." + EXT + r")(?![A-Za-z0-9_])")
NUMS = r"\d+(?:\s*[-–～~]\s*\d+)?(?:\s*[,，、]\s*\d+(?:\s*[-–～~]\s*\d+)?(?![\d.]|\s*[个项条次处种行款%]))*"
AFTER_RX = re.compile(r"[:：](" + NUMS + r")")
BARE_RX = re.compile(r"(?<=[`（(、，,；; ]):(" + NUMS + r")(?=[`）)、，,；;。 ]|$)")


class Repo:
    def __init__(self, path, rev):
        self.path, self.rev = path, rev
        self.files = self._git("ls-tree", "-r", "--name-only", rev).decode().split("\n")
        self.cache = {}

    def _git(self, *args):
        return subprocess.run(["git", "-C", self.path, "-c", "core.quotepath=false", *args],
                              check=True, capture_output=True).stdout

    def candidates(self, name):
        return [f for f in self.files if f == name or f.endswith("/" + name)]

    def lines(self, f):
        if f not in self.cache:
            data = self._git("cat-file", "blob", f"{self.rev}:{f}").decode("utf-8", "replace")
            self.cache[f] = data.split("\n")[:-1] if data.endswith("\n") else data.split("\n")
        return self.cache[f]


def r6(docs, repo, rep):
    n = unresolved = 0
    for doc, no, line in each_line(docs):
        names = [(m.start(), m.end(), m.group(1)) for m in NAME_RX.finditer(line)
                 if line[max(0, m.start() - 2):m.start()] != "['"]  # TABLE['x.yml'] is a dictionary key
        refs = []
        taken = set()
        for s, e, name in names:
            m = AFTER_RX.match(line, e)
            if m:
                refs.append((s, m.end(), name, m.group(1)))
                taken.add(m.start())
        for m in BARE_RX.finditer(line):
            if m.start() in taken:
                continue
            prior = [x for x in names if x[1] <= m.start()]
            if not prior:
                unresolved += 1
                rep.advisories.append({"rule": "R6", "file": doc.key, "line": no, "token": m.group(0),
                                       "why": "bare line number with no file name earlier on the line; not checked", "excerpt": excerpt(line, m.start(), m.end())})
                continue
            refs.append((m.start(), m.end(), prior[-1][2], m.group(1)))
        for s, e, name, spec in refs:
            spans = []
            for part in re.split(r"[,，、]", spec):
                nums = [int(x) for x in re.findall(r"\d+", part)]
                spans.append((nums[0], nums[-1]))
            n += len(spans)
            cands = repo.candidates(name)
            if not cands:
                rep.hit("R6", doc.key, no, line, s, e, f"{name}:{spec}", "no such file at the baseline commit")
                continue
            for a, b in spans:
                ok = [f for f in cands if 1 <= a <= b <= len(repo.lines(f))]
                if not ok:
                    rep.hit("R6", doc.key, no, line, s, e, f"{name}:{a}-{b}",
                            "line number out of range or reversed: " + ", ".join(f"{f}({len(repo.lines(f))} lines)" for f in cands[:4]))
                    continue
                # Advisory only: a backticked name right before the reference should appear near the cited lines.
                head = line[max(0, s - 60):s]
                sym = re.search(r"`([A-Za-z_][A-Za-z0-9_]{4,})(?:\(\))?`\s*[（(，,]\s*(?:现行)?(?:的)?`?$", head)
                if sym and not any(sym.group(1) in "\n".join(repo.lines(f)[max(0, a - 6):b + 5]) for f in ok):
                    rep.advisories.append({"rule": "R6", "file": doc.key, "line": no, "token": f"{name}:{a}-{b}",
                                           "why": f"`{sym.group(1)}` is not near the cited lines (+-5)",
                                           "excerpt": excerpt(line, s, e)})
    rep.stats.update(R6_line_refs=n, R6_unresolved_bare=unresolved)


# ---------------------------------------------------------------- R8
CODE = r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+|conflict)`"
TRIGGER_RX = re.compile(
    r"(?:(?<![\d.,$])(?:400|401|403|404|409|410|413|429|500|502|503|504)|返回?(?:现行的?)?|拒绝码|错误码|拒收码|error_code\s*(?:=|为|:)?|码为|码取)\s*\**\s*" + CODE)
NEXT_RX = re.compile(r"(?:（[^（）]{0,30}）)?\s*(?:[、/]|或|与|和)\s*\**" + CODE)
SUFFIX_RX = re.compile(
    r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)*_(?:mismatch|expired|exceeded|disabled|missing|unavailable|not_found|conflict|forbidden|rejected|revoked|unsupported|unimplemented|in_use|exhausted))`")


def detail_values(rows):
    """Values listed in the details of the table rows: registered values, not error codes themselves."""
    out = set()

    def walk(x):
        if isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str):
            out.add(x)

    for row in rows:
        walk(row.get("details"))
    return out


def r8(cfg, docs, table, excepted, rep, details=frozenset()):
    seen = {}
    for doc, no, line in each_line([d for d in docs if d.key == cfg.second]):
        found = []
        for m in TRIGGER_RX.finditer(line):
            found.append((m.start(1) - 1, m.end(), m.group(1), "context"))
            pos = m.end()
            while (n := NEXT_RX.match(line, pos)):
                found.append((n.start(1) - 1, n.end(), n.group(1), "listed with another"))
                pos = n.end()
        for m in SUFFIX_RX.finditer(line):
            found.append((m.start(), m.end(), m.group(1), "suffix"))
        done = set()
        for s, e, code, how in found:
            if code in done:
                continue
            done.add(code)
            seen.setdefault(code, []).append(no)
            if code not in table and code not in excepted and code not in details:
                rep.hit("R8", doc.key, no, line, s, e, code, f"in neither the error code table nor its exception list (found by {how})")
    rep.stats.update(R8_codes_seen=len(seen), R8_codes_in_table=len(set(seen) & table),
                     R8_table_size=len(table), R8_exception_names=len(excepted))


# ---------------------------------------------------------------- exceptions
def apply_exceptions(rep, docs, path):
    if not path:
        rep.stats["exceptions_used"] = 0
        return []
    try:
        with open(path, encoding="utf-8-sig") as fh:
            entries = json.load(fh)["exceptions"]
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise ValueError("exceptions must be a list of objects")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        rep.hits.append({"rule": "R0", "file": path, "line": 0, "token": "", "why": f"cannot read the exceptions file: {exc}",
                         "excerpt": "", "sha256": ""})
        return []
    index, excused = {}, []
    for i, e in enumerate(entries):
        if not all(isinstance(e.get(k), str) and e[k].strip() for k in ("rule", "file", "sha256", "reason")) \
                or not isinstance(e.get("tokens"), list) or not e["tokens"] \
                or not all(isinstance(t, str) for t in e["tokens"]):
            rep.hits.append({"rule": "R0", "file": path, "line": 0, "token": str(i), "excerpt": "", "sha256": "",
                             "why": "an entry lacks rule, file, sha256, reason, or tokens"})
            continue
        for t in e["tokens"]:
            index[(e["rule"], e["file"], e["sha256"], t)] = [i, False, e["reason"]]
    keep = []
    for h in rep.hits:
        key = (h["rule"], h["file"], h["sha256"], h["token"])
        if key in index:
            index[key][1] = True
            excused.append(dict(h, reason=index[key][2]))
        else:
            keep.append(h)
    for (rule, f, digest, token), (i, used, _) in index.items():
        if not used:
            keep.append({"rule": "R0", "file": path, "line": 0, "token": token, "excerpt": "", "sha256": digest,
                         "why": f"stale exception (entry {i}: {rule} {f}): the line changed or no longer hits"})
    rep.hits = keep
    rep.stats["exceptions_used"] = len(excused)
    return excused


RULE_NAMES = {
    "R1": "pointer words", "R2": "ids and items", "R3": "sections and base lines", "R4": "banned words",
    "R5": "acceptance ids", "R6": "file:line", "R7": "retired wording", "R8": "error codes", "R0": "exceptions file",
}


def run(cfg, first, second, base_path, repo_path, baseline, codes_path, codes_exc_path=None, exceptions=None):
    def read(p, label):
        with open(p, encoding="utf-8-sig") as fh:
            text = fh.read()
        if not text.strip():
            raise ConfigError(f"input {label} is empty")
        return text

    if len({os.path.realpath(p) for p in (first, second, base_path)}) != 3:
        raise ConfigError("the three input paths must name different files")
    docs = [Doc(cfg.first, read(first, cfg.first)), Doc(cfg.second, read(second, cfg.second))]
    base_text = read(base_path, cfg.base)
    base = Doc(cfg.base, base_text[:-1] if base_text.endswith("\n") else base_text)
    # A wrong path order would check each rule against the wrong document.
    if not any(b["doc"] == cfg.first for b in decision_blocks(cfg, docs[:1]).values()):
        raise ConfigError("the first input defines no decision; check the path order")
    if not any(line.startswith("|") and cfg.def_rx.match(line) and
               cfg.def_rx.match(line).group(1).rsplit("-", 1)[0] in cfg.acceptance for line in docs[1].lines):
        raise ConfigError("the second input has no acceptance definition row; check the path order")
    if not base.sections:
        raise ConfigError("the base input has no numbered heading; check the path order")
    with open(codes_path, "rb") as fh:
        rows = tomllib.load(fh)["codes"]
    table = {c["code"] for c in rows}
    excepted = set()
    if codes_exc_path:
        with open(codes_exc_path, "rb") as fh:
            for e in tomllib.load(fh)["exceptions"]:
                if str(e.get("reason", "")).strip():
                    excepted.add(e["name"])
    rep = Report(docs)
    r1_r7(cfg, docs, rep)
    r2(cfg, docs, rep)
    r3(cfg, docs, base, rep)
    r4_words(cfg, docs, rep)
    r5(cfg, docs, rep)
    r6(docs, Repo(repo_path, baseline), rep)
    r8(cfg, docs, table, excepted, rep, detail_values(rows))
    excused = apply_exceptions(rep, docs, exceptions)
    rep.hits.sort(key=lambda h: (h["rule"], h["file"], h["line"]))
    return rep, excused


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("first_plan")
    ap.add_argument("second_plan", help="the document that defines the acceptance ids and names the error codes")
    ap.add_argument("base_plan")
    ap.add_argument("--config", required=True, help="word lists, id families, labels, retired wording (TOML)")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--error-codes", required=True)
    ap.add_argument("--error-code-exceptions", help="error code exception list (TOML)")
    ap.add_argument("--exceptions", help="exceptions keyed by line sha256 (JSON)")
    ap.add_argument("--json", help="write every result, with private text, to this file")
    ap.add_argument("--show-text", action="store_true",
                    help="also print the matched text, reason, and excerpt (private text)")
    args = ap.parse_args(argv)
    try:
        rep, excused = run(load_config(args.config), args.first_plan, args.second_plan, args.base_plan, args.repo,
                           args.baseline, args.error_codes, args.error_code_exceptions, args.exceptions)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump({"hits": rep.hits, "excused": excused, "advisories": rep.advisories, "stats": rep.stats},
                          fh, ensure_ascii=False, indent=1)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot open a file: {exc.strerror}: {exc.filename}", file=sys.stderr)
        return 2
    except Exception as exc:  # an exception message or traceback can quote private text
        print(f"error: the check could not run ({type(exc).__name__})", file=sys.stderr)
        return 2
    for rule in ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R0"]:
        hits = [h for h in rep.hits if h["rule"] == rule]
        print(f"== {rule} {RULE_NAMES[rule]}: {len(hits)} hits, {sum(e['rule'] == rule for e in excused)} excepted")
        for h in hits:
            where = "exceptions file" if rule == "R0" else h["file"]
            detail = f" {h['token']} -- {h['why']} | {h['excerpt']}" if args.show_text else ""
            print(f"{where}:{h['line']}: [{rule}]{detail}")
    print(f"== advisories (not counted in the exit status): {len(rep.advisories)}")
    print("== stats:", json.dumps(rep.stats))
    return 1 if rep.hits else 0


if __name__ == "__main__":
    sys.exit(main())
