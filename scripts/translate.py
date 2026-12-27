"""构建简体中文详情。原文逐段去重、翻译、合并，任何阶段都不覆盖来源字段。"""
import argparse
from collections import Counter
import concurrent.futures
import functools
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

if __package__:
    from .sync import CACHE, SITE, bundle, download, encode
    from .verify import read
else:
    from sync import CACHE, SITE, bundle, download, encode
    from verify import read

# Mozilla 将此版本标为 en → zh-Hans Release。固定文件及摘要，不依赖浏览器内部发现接口。
MODEL_URL = ("https://storage.googleapis.com/moz-fx-translations-data--303e-prod-translations-data/"
             "models/en-zh/llmaat_finetune10M_qe8_f2_ByQcSxGXQRqGi-UTxYE43g/exported/")
LEX_URL = ("https://firefox-settings-attachments.cdn.mozilla.net/main-workspace/"
           "translations-models-v2/900beaed-2dba-4a88-ad7c-852ec9e73f6a.zst")
FILES = {
    "model.enzh.intgemm.alphas.bin": "4e5accc141373565ddc8fa1565bceaa8d0c3482a82cab8131c719ebcc6c2157c",
    "srcvocab.enzh.spm": "bd9b65504acc6d9726dd281f7defc2adb7c2c22d0688fe2f84697de25197c8c5",
    "trgvocab.enzh.spm": "aded6993c36e440284d11cec3f6b8aef9c0e43188a772d80be342a713adf223d",
    "lex.50.50.enzh.s2t.bin": "4a5e5827788060f1d718a8132b69440929387514a045796e9b77f935db68c055",
}
MODEL = CACHE / "model-zh"
DATA = SITE / "data"
WORK = CACHE / "zh-work"
MEMORY = CACHE / "zh-v1" / "memory.gz"
VERSION = "firefox-zh-hans-v1"

# 只有自然语言送入模型。保留网址、代码、CVE 编号与明确的版本号。
VERBATIM = re.compile(r"https?://[^\s<>\"一-鿿]+|[\x60][^\x60\n]+[\x60]|\b(?:CVE-\d{4}-\d+(?:\.\d+[a-zA-Z]?)?|GHSA-[\w-]+|[a-fA-F0-9]{20,})\b")
VERSION_NUM = re.compile(r"(?<!\d)\d+(?:\.(?:\d+|[xX*]))+(?!\d)")
NUMBERS = re.compile(r"\d+(?:\.+(?:\d+|[xX*]))*")
# 版本号可能紧连提交摘要或表达式。常规分词造成数字错位时保留完整标识符。
TECHNICAL = re.compile(r"(?<!\S)\S*\d\S*|" + VERBATIM.pattern)
LATIN = re.compile(r"[A-Za-z]{2,}")
BOUNDARY = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9(\[])")
PACKAGE_RANGE = re.compile(
    r"^([@\w.][\w:@./+-]*) (?:versions? )?(?:(?:from )?(v?\d+(?:\.\d+)+) )?"
    r"before (v?\d+(?:\.\d+)+) (.+)$", re.I
)
ENGINE = None


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def setup_model():
    MODEL.mkdir(parents=True, exist_ok=True)
    for name, expected in FILES.items():
        dest = MODEL / name
        if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == expected:
            continue
        if name.startswith("lex."):
            # 使用 Firefox 正式发布的词典，训练存储桶里的导出版本存在差异。
            packed = download(LEX_URL)
            if hashlib.sha256(packed).hexdigest() != "c7e4b2ee202e6cf526d07f9c5a47b759ba32b0b42a5353d3db4ee1ff3bfb5217":
                raise ValueError("词典压缩包校验失败")
            data = subprocess.run(["zstd", "-dc"], input=packed, stdout=subprocess.PIPE, check=True).stdout
        else:
            data = download(MODEL_URL + name + ".gz")
            if data.startswith(b"\x1f\x8b"):
                data = gzip.decompress(data)
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"{name} 模型校验失败")
        dest.write_bytes(data)


def init_worker():
    from fxtranslate import Translator
    global ENGINE
    ENGINE = Translator(*[(MODEL / f).read_bytes() for f in FILES])


def split_long(text):
    # 控制单次输入长度，避免推理引擎在上下文边界静默截断。
    while len(text) > 370:
        pos = max(text.rfind(sep, 135, 360) for sep in (", ", "; ", ": "))
        if pos < 0:
            pos = text.rfind(" ", 120, 360)
        if pos < 0:
            pos = 359
        yield text[:pos+1].strip()
        text = text[pos+1:].strip()
    if text:
        yield text


@functools.lru_cache(maxsize=16384)
def sentence(text):
    if not LATIN.search(text):
        return text
    version_range = PACKAGE_RANGE.match(text)
    if version_range and version_range[1].lower() not in ("version", "versions", "all", "prior"):
        package, start, end, rest = version_range.groups()
        interval = (f"≥ {start}，" if start else "") + f"< {end}"
        return f"{package}（{interval}）" + sentence(rest)
    # 明确的升级短句直接套用术语，避免把版本边界改成受影响版本。
    match = re.fullmatch(r"(?:please )?(?:upgrade|update) to (?:version )?([vV]?\d[\w.-]*?\d)"
                         r"( or (?:later|higher|newer))?\.?", text, re.I)
    if match:
        return "请升级至 " + match[1] + (" 或更高版本。" if match[2] else " 版本。")
    translated = ENGINE.translate(text).strip()
    if not translated:
        # 仅含命令、文件名、商标等的片段有时没有可译内容。
        return text
    # 模型错写或遗漏版本时，将版本作为不可翻译的边界，重新翻译周围的文本。
    if not same_versions(text, translated):
        def fragment(s):
            output = ENGINE.translate(s).strip() if LATIN.search(s) else s
            return output if output and not VERSION_NUM.search(output) else s
        return pieces(text, NUMBERS, fragment)
    if "out-of-bounds" in text.lower():
        translated = re.sub(r"外向|越界限|边界外|界外|超出界限", "越界", translated)
    if "denial of service" in text.lower():
        translated = translated.replace("服务被拒绝", "拒绝服务")
    if "use-after-free" in text.lower():
        translated = translated.replace("免费使用", "释放后使用").replace("使用后免费", "释放后使用")
    return re.sub(r"(?<=[一-鿿]),|,(?=[一-鿿])", "，", translated)


def same_versions(source, chinese):
    a = VERSION_NUM.findall(source)
    b = VERSION_NUM.findall(chinese)
    return a == b or Counter(a) == Counter(b)


def pieces(text, pattern, translate):
    result, start = [], 0
    for m in pattern.finditer(text):
        if prefix := text[start:m.start()].strip():
            result.append(translate(prefix))
        result.append(m.group())
        start = m.end()
    if tail := text[start:].strip():
        result.append(translate(tail))
    return " ".join(result)


def prose(text):
    return " ".join(sentence(chunk) for unit in BOUNDARY.split(text) for chunk in split_long(unit))


def translate(text):
    lines = []
    code = False
    # CVE 中的内核公告常以固定列宽换行，先拼回连续的英文段落。
    joined = re.sub(r"(?<=[a-z,])\r?\n(?=[a-z]{2,}\s)", " ", text) if chr(96)*3 not in text else text
    for line in joined.splitlines():
        if line.strip().startswith(chr(96) * 3):
            code = not code
            lines.append(line)
        elif code or line.lstrip().startswith("$ ") or not LATIN.search(line):
            lines.append(line)
        else:
            translated = pieces(line, VERBATIM, prose)
            if not same_versions(line, translated):
                translated = pieces(line, TECHNICAL, prose)
            lines.append(translated)
    result = "\n".join(lines).strip()
    if not result and text.strip():
        raise ValueError("译文缺失")
    return result or text


def fields(row):
    """原文和译文使用同样的字段名及数组下标。"""
    source = {"description": row["description"], "solutions": row["solutions"],
              "workarounds": row["workarounds"]}
    if row.get("excerpt"):
        source["excerpt"] = row["excerpt"]
    if row.get("kev"):
        source["kev"] = row["kev"][1]
    return source


def strings(row):
    for value in fields(row).values():
        yield from value if isinstance(value, list) else [value]


def terminology(source, chinese):
    """结合原文纠正常见的安全术语误译。缓存的译文也会应用同一套规则。"""
    before = re.match(r"^In ([\w.+-]+) before (v?\d+(?:\.\d+)+),", source, re.I)
    if before:
        product, version = before.groups()
        prefix = rf"^在\s*{re.escape(product)}\s*之前的\s*{re.escape(version)}\s*中[,，]"
        chinese = re.sub(prefix, f"在 {product} 早于 {version} 的版本中，", chinese, flags=re.I)
    if not re.search("[一-鿿]", chinese) and not re.search(r"https?://", chinese):
        chinese = re.sub(r"\bXSS\b", "跨站脚本（XSS）", chinese)
        chinese = re.sub(r"\bCSRF\b", "跨站请求伪造（CSRF）", chinese)
    en = source.lower().replace("-", " ")
    if "use after free" in en:
        chinese = re.sub(r"免费(漏洞|问题)后的使用", r"释放后使用\1", chinese)
        chinese = re.sub(r"免费后(?:的|会)?使用|使用后免费|免费使用|免使用(?=漏洞|问题)", "释放后使用", chinese)
    if "out of bound" in en:
        chinese = re.sub(r"外向(?=堆|读取|写入|访问)|出界|边界外", "越界", chinese)
    if "race condition" in en:
        chinese = re.sub(r"比赛条件|比赛状态|竞赛条件", "竞态条件", chinese)
    if "denial of service" in en:
        chinese = chinese.replace("服务拒绝", "拒绝服务")
    if "cross site" in en:
        chinese = re.sub(r"(交叉路口|交叉站点|跨站点)(?=脚本|请求伪造)", "跨站", chinese)
        chinese = chinese.replace("存储跨站脚本", "存储型跨站脚本")
    if "sanitiz" in en or "sanitis" in en:
        chinese = chinese.replace("消毒液", "过滤器").replace("消毒", "过滤")
    if "output escaping" in en:
        chinese = re.sub(r"输出(?:脱水|脱逃|输出的退出功能|功能(?=不足))", "输出转义", chinese)
    if "low calorie" in en and "mime" in en:
        chinese = chinese.replace("低热量", "轻量级")
    return chinese


def mapped(row, translations):
    def lookup(text):
        return terminology(text, translations[digest(text)]) if text.strip() else text

    return {name: [lookup(t) for t in value] if isinstance(value, list) else lookup(value)
            for name, value in fields(row).items()}


def load_cache(path):
    with gzip.open(path, 'rb') as f:
        return json.load(f)


def save_cache(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    with gzip.open(temp, "wb", compresslevel=2) as f:
        f.write(encode(value))
    temp.replace(path)


def prepare(max_parts):
    previous = load_cache(MEMORY) if MEMORY.exists() else {}
    used, tasks = {}, {}
    for file in sorted(DATA.glob("[0-9]*.js")):
        for row in read(file).values():
            for text in strings(row):
                if not text.strip():
                    continue
                key = digest(text)
                if key in previous and same_versions(text, previous[key]):
                    used[key] = previous[key]
                else:
                    tasks[key] = text
    if not tasks and not used:
        raise ValueError("没有找到可翻译的 CVE 数据")
    WORK.mkdir(parents=True, exist_ok=True)
    for old in WORK.glob("result-*.gz"):
        old.unlink()
    save_cache(WORK / "reused.gz", used)
    # 按长度排序后轮转分配，避免某个分片集中超长公告。
    texts = sorted(tasks.values(), key=len, reverse=True)
    parts = max(1, min(max_parts, (sum(map(len, texts)) + 1599999) // 1600000))
    save_cache(WORK / "tasks.gz", [parts, texts])
    print(f"复用 {len(used)} 段，新增或变更 {len(tasks)} 段，分为 {parts} 份", file=sys.stderr)
    print(json.dumps(list(range(parts))))


def work(part, jobs):
    parts, texts = load_cache(WORK / "tasks.gz")
    texts = texts[part::parts]
    result = {}
    if texts:
        setup_model()
        print(f"分片 {part} 共 {len(texts)} 段，{jobs} 个 CPU 进程", flush=True)
        with concurrent.futures.ProcessPoolExecutor(jobs, initializer=init_worker) as pool:
            for i, value in enumerate(pool.map(translate, texts, chunksize=8)):
                result[digest(texts[i])] = value
                if (i + 1) % 2000 == 0:
                    print(f"已完成 {i+1}/{len(texts)}", flush=True)
    save_cache(WORK / f"result-{part}.gz", result)


def finish():
    translations = load_cache(WORK / "reused.gz")
    for result in sorted(WORK.glob("result-*.gz")):
        translations.update(load_cache(result))
    count = 0
    for file in sorted(DATA.glob("[0-9]*.js")):
        entries = read(file)
        for row in entries.values():
            row["zh"] = mapped(row, translations)
            count += 1
        bundle(file, file.stem, entries)
    info, rows = read(DATA / "latest.js")
    if count != info["total"]:
        raise ValueError("翻译记录数与全量记录数不符")
    info["translation"] = {"model": VERSION, "count": count}
    bundle(DATA / "latest.js", "latest", [info, rows])
    save_cache(MEMORY, translations)
    print(f"已合并 {count} 条双语记录，共 {len(translations)} 段不同的原文")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("prepare", "work", "finish", "all"), default="all", nargs="?")
    parser.add_argument("--part", type=int, default=0)
    parser.add_argument("--max-parts", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    args = parser.parse_args()
    if args.step in ("prepare", "all"):
        prepare(args.max_parts if args.step == "prepare" else 1)
    if args.step in ("work", "all"):
        work(args.part, args.jobs)
    if args.step in ("finish", "all"):
        finish()
