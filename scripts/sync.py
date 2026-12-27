"""构建 VulnScope 的纯静态数据包。运行时只依赖 Python 3.9+ 标准库。"""
import argparse
import base64
import collections
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache"
SITE = ROOT / "site"
RELEASE = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ID = re.compile(r"CVE-(\d{4})-(\d{4,19})")
UTC = dt.timezone.utc
CST = dt.timezone(dt.timedelta(hours=8))


def download(url, dest=None):
    for attempt in range(3):
        try:
            request = Request(url, headers={"User-Agent": "VulnScope-static/1.0", "Accept-Encoding": "gzip"})
            if url == RELEASE and os.getenv("GITHUB_TOKEN"):
                request.add_unredirected_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
            with urlopen(request, timeout=90) as response:
                stream = gzip.GzipFile(fileobj=response) if response.headers.get("Content-Encoding") == "gzip" else response
                if dest is None:
                    return stream.read()
                with dest.open("wb") as file:
                    shutil.copyfileobj(stream, file, 1024 * 1024)
                return
        except (OSError, EOFError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def asset(release, marker):
    return next(x for x in release["assets"] if marker in x["name"] and x["name"].endswith(".zip"))


def check_asset(path, info):
    if path.stat().st_size != info["size"]:
        raise ValueError(f"{info['name']} 下载不完整")
    if info.get("digest"):
        sha = hashlib.sha256()
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                sha.update(chunk)
        if "sha256:" + sha.hexdigest() != info["digest"]:
            raise ValueError(f"{info['name']} 校验失败")


def stamp(date):
    parsed = dt.datetime.fromisoformat(re.sub(r"(\.\d{3})\d*", r"\1", date.replace("Z", "+00:00")))
    if not parsed.tzinfo:
        parsed = parsed.replace(tzinfo=UTC)
    return int(parsed.timestamp() * 1000)


def bucket(cve):
    year, num = ID.fullmatch(cve).groups()
    return f"{year}-{num[:-3]}"


def string(value):
    clean = " ".join(str(value or "").split())
    return "" if clean.lower() in ("n/a", "na", "unknown", "not applicable", "unspecified") else clean


def original(entries):
    entries = [x for x in entries if x.get("value")]
    return next((x for x in entries if x.get("lang", "").startswith("en")), next(iter(entries), {}))


def rating(containers):
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
        for data in containers:
            for metric in data.get("metrics", []):
                part = metric.get(key, {})
                if part.get("baseScore") is not None:
                    return (part["baseScore"], part["version"], data.get("providerMetadata", {}).get("shortName", "CNA"))
    return None


def link(url):
    try:
        split = urlsplit(url)
        return bool(split.scheme in ("https", "http") and split.hostname and not split.username)
    except ValueError:
        return False


def normalize(record):
    meta = record["cveMetadata"]
    if meta["state"] != "PUBLISHED":
        return None
    if not ID.fullmatch(meta["cveId"]):
        raise ValueError("无效的 CVE 编号")
    data = record["containers"]["cna"]
    extras = record["containers"].get("adp", [])
    description = original(data.get("descriptions", []))
    problems = [v for group in data.get("problemTypes", []) for v in group["descriptions"]]
    code = next((match[0] for p in problems if (match := re.search(r"CWE-\d+", p.get("cweId") or p.get("description", "")))), "")
    products, vendor, product = [], "", ""
    for item in data.get("affected", []):
        maker = string(item.get("vendor"))
        name = string(item.get("product")) or string(item.get("packageName"))
        if not product and name:
            vendor, product = maker, name
        versions = []
        for v in item.get("versions", []):
            if v.get("status") != "affected":
                continue
            start = string(v.get("version"))
            end, inclusive = string(v.get("lessThan")), string(v.get("lessThanOrEqual"))
            condition = start
            if end or inclusive:
                condition = (f"≥ {start} " if start and start not in ("0", "*") else "")
                condition += f"< {end}" if end else f"≤ {inclusive}"
            for change in v.get("changes", []):
                condition += f" ({change['at']}: {change['status']})"
            if condition:
                versions.append(condition)
        if name or maker or versions:
            products.append([maker, name, versions])
    refs = {}
    for entry in [data] + extras:
        for ref in entry.get("references", []):
            tags = ref.get("tags", [])
            url = ref.get("url", "")
            if not link(url) or "exploit" in tags:
                continue
            label = next((k for k in ("patch", "vendor-advisory", "release-notes", "mitigation") if k in tags), "reference")
            if url not in refs or label == "patch":
                refs[url] = label
    return {
        "id": meta["cveId"], "published": stamp(meta["datePublished"]),
        "updated": stamp(meta.get("dateUpdated") or meta["datePublished"]),
        "issuer": meta.get("assignerShortName") or data.get("providerMetadata", {}).get("shortName", "CNA"),
        "title": data.get("title", ""), "description": description.get("value", ""),
        "lang": description.get("lang", ""), "vendor": vendor, "product": product, "targets": products,
        "cwe": code, "problem": string(next(iter(problems), {}).get("description")),
        "rating": rating([data] + extras),
        "solutions": [x["value"] for x in data.get("solutions", []) if x.get("value")],
        "workarounds": [x["value"] for x in data.get("workarounds", []) if x.get("value")],
        "refs": refs,
    }


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def compress(value):
    return gzip.compress(encode(value), compresslevel=5, mtime=0)


def baseline(archive, directory):
    # 官方全量包有两层 zip。逐桶读取，避免解压到公开目录或一次载入所有详情。
    directory.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as outer, tempfile.TemporaryFile(dir=CACHE) as inner:
        if "cves.zip" in outer.namelist():
            with outer.open("cves.zip") as packed:
                shutil.copyfileobj(packed, inner, 1024 * 1024)
            inner.seek(0)
            source = zipfile.ZipFile(inner)
        else:
            source = outer
        with source:
            groups = collections.defaultdict(list)
            for name in source.namelist():
                key = Path(name).stem
                if ID.fullmatch(key):
                    groups[bucket(key)].append(name)
            count = 0
            for key, names in sorted(groups.items()):
                part = {}
                for name in names:
                    row = normalize(json.loads(source.read(name)))
                    if row:
                        part[row["id"]] = row
                count += len(part)
                (directory / f"{key}.gz").write_bytes(compress(part))
    if count < 200000:
        raise RuntimeError(f"全量 CVE 记录数异常：{count}")
    (directory / "complete").write_text(str(count))
    print("CVE 基线已就绪", count, flush=True)


def get_baseline(info):
    date = info["name"][:10]
    directory = CACHE / ("base-v1-" + date)
    if not (directory / "complete").exists():
        path = CACHE / info["name"]
        if not path.exists():
            print("下载 CVE 全量包", date, flush=True)
            download(info["browser_download_url"], path)
        try:
            check_asset(path, info)
        except ValueError:
            path.unlink()
            raise
        baseline(path, directory)
        path.unlink()
    return directory


def raw_record(cve):
    year, num = ID.fullmatch(cve).groups()
    record = json.loads(download(f"{RAW}{year}/{num[:-3]}xxx/{cve}.json"))
    if record["cveMetadata"]["cveId"] != cve:
        raise ValueError(f"{cve} 的数据不匹配")
    return record


def changes(release, date):
    # 同一天的 delta 包为累计变更。再用变更日志补齐打包时差与跨日边界。
    records = {}
    if any("_delta_CVEs_" in x["name"] for x in release["assets"]):
        info = asset(release, "_delta_CVEs_")
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            path = Path(tmp) / "delta.zip"
            download(info["browser_download_url"], path)
            check_asset(path, info)
            with zipfile.ZipFile(path) as archive:
                for name in archive.namelist():
                    if ID.fullmatch(Path(name).stem):
                        record = json.loads(archive.read(name))
                        records[record["cveMetadata"]["cveId"]] = record
    log = json.loads(download(RAW + "deltaLog.json"))
    since = stamp(date + "T00:00:00Z")
    if stamp(log[-1]["fetchTime"]) > since:
        raise RuntimeError("CVE 增量日志未覆盖基线时间")
    pending = set()
    for entry in log:
        if stamp(entry["fetchTime"]) < since:
            continue
        for item in entry["new"] + entry["updated"]:
            key = item["cveId"]
            previous = records.get(key, {}).get("cveMetadata", {})
            if (not previous.get("dateUpdated") or not item.get("dateUpdated")
                    or stamp(previous["dateUpdated"]) < stamp(item["dateUpdated"])):
                pending.add(key)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for record in pool.map(raw_record, sorted(pending)):
            records[record["cveMetadata"]["cveId"]] = record
    updates = collections.defaultdict(dict)
    for key, record in records.items():
        updates[bucket(key)][key] = normalize(record)
    print(f"CVE 增量 {len(records)}，其中实时补入 {len(pending)}", flush=True)
    return updates, log[0]["fetchTime"]


def data_sources():
    kev = json.loads(download(KEV))
    known = {item["cveID"]: [item["dateAdded"], item["requiredAction"]] for item in kev["vulnerabilities"]}
    if not known or len(known) != kev["count"]:
        raise ValueError("KEV 记录不完整")
    nvd = {}
    for feed in ("recent", "modified"):
        items = json.loads(gzip.decompress(download(NVD.format(feed))))
        if len(items["vulnerabilities"]) != items["totalResults"]:
            raise ValueError("NVD 记录不完整")
        for entry in items["vulnerabilities"]:
            cve = entry["cve"]
            if cve.get("vulnStatus") == "Rejected":
                continue
            metrics = cve.get("metrics", {})
            scores = [m["cvssData"] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")
                      for m in metrics.get(k, [])]
            patches = [r["url"] for r in cve.get("references", []) if "Patch" in r.get("tags", []) and link(r["url"])]
            score = [scores[0]["baseScore"], scores[0]["version"], "NVD"] if scores else None
            nvd[cve["id"]] = score, patches
    return known, nvd, kev["catalogVersion"]


FIX_SENTENCE = re.compile(
    r"\b(?:(?:is|are|was|were|has been|have been) (?:fixed|resolved|patched|addressed) in"
    r"|(?:recommended to|advised to|should|must|please) (?:upgrade|update) to"
    r"|^(?:upgrade|update) to) (?:versions? )?v?\d"
    r"|\bupgrading to (?:version )?v?\d\S* .{0,32}\b(?:fix|resolve|mitigate)s?\b", re.I
)


def fix_excerpt(description):
    """只摘录带版本的明确修复语句，不将受影响范围的上界当成修复版本。"""
    if not re.search("fix|resolv|patch|address|upgrad|update", description, re.I):
        return ""
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", description):
        if FIX_SENTENCE.search(sentence) and not re.search(r"\b(not|never|unless|cannot)\b", sentence, re.I):
            return sentence.strip()
    return ""


def index_row(row):
    labels = row["refs"].values()
    if "patch" in labels or "nvd-patch" in labels:
        fix = 1
    elif row["solutions"] or row.get("excerpt"):
        fix = 2
    elif row["workarounds"] or "mitigation" in labels or row.get("kev"):
        fix = 3
    elif "vendor-advisory" in labels or "release-notes" in labels:
        fix = 4
    else:
        fix = 0
    return [row["id"], row["published"], row["product"], row["vendor"], row["cwe"],
            row["rating"][0] if row["rating"] else None, fix, int(bool(row.get("kev"))),
            row["title"] or row["problem"]]


def bundle(path, key, payload):
    # ASCII 数据包装可双击打开，外部文本从不拼入可执行的脚本。
    content = base64.b64encode(compress(payload)).decode("ascii")
    path.write_text(f'VulnData("{key}","{content}");\n', encoding="ascii")
    if path.stat().st_size >= 24 * 1024 * 1024:
        raise ValueError(f"静态文件过大：{key}")


def build(directory, output, updates, known, nvd, info, now):
    start = int((now.astimezone(CST).replace(hour=0, minute=0, second=0, microsecond=0)
                 - dt.timedelta(days=29)).timestamp() * 1000)
    archive, latest = [], []
    batches = []
    total = 0
    keys = sorted({x.stem for x in directory.glob("*.gz")} | set(updates))
    for key in keys:
        f = directory / (key + ".gz")
        rows = json.loads(gzip.decompress(f.read_bytes())) if f.exists() else {}
        rows.update(updates.get(key, {}))
        part = {}
        for cve, row in rows.items():
            if row is None:
                continue
            if cve in known:
                row["kev"] = known[cve]
            if not row["solutions"]:
                excerpt = fix_excerpt(row["description"])
                if excerpt:
                    row["excerpt"] = excerpt
            if cve in nvd:
                score, links = nvd[cve]
                row["rating"] = row["rating"] or score
                for url in links:
                    if row["refs"].get(url) != "patch":
                        row["refs"][url] = "nvd-patch"
            part[cve] = row
            item = index_row(row)
            if row["published"] >= start:
                latest.append(item)
            else:
                archive.append(item)
            total += 1
        bundle(output / (key + ".js"), key, part)
        if len(archive) >= 30000:
            name = f"archive-{len(batches)}"
            batches.append(name)
            bundle(output / (name + ".js"), name, archive)
            archive = []
    if archive:
        name = f"archive-{len(batches)}"
        batches.append(name)
        bundle(output / (name + ".js"), name, archive)
    if total < int((directory / "complete").read_text()) * 0.95 or not latest:
        raise RuntimeError("CVE 数量异常，取消发布")
    info.update({"total": total, "generated": int(now.timestamp() * 1000), "batches": batches})
    latest.sort(key=lambda x: -x[1])
    bundle(output / "latest.js", "latest", [info, latest])
    print(f"构建完成，共 {total:,} 条 CVE，近 30 天 {len(latest):,} 条", flush=True)


def sync(mode=""):
    CACHE.mkdir(exist_ok=True)
    metadata = CACHE / "release.json"
    if mode == "prepared":
        release = json.loads(metadata.read_bytes())
    else:
        try:
            release = json.loads(download(RELEASE))
        except OSError:
            if not metadata.is_file() or time.time() - metadata.stat().st_mtime > 86400:
                raise
            print("发布接口暂不可用，复用最近的基线版本，仍从官方变更日志同步最新记录。", file=sys.stderr)
            release = json.loads(metadata.read_bytes())
        else:
            metadata.write_bytes(encode(release))
    info = asset(release, "_all_CVEs_")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}_all_CVEs_at_midnight\.zip(?:\.zip)?", info["name"]):
        raise ValueError("未知的 CVE 基线文件名")
    if mode == "prepare":
        print(info["name"][:10])
        return
    directory = get_baseline(info)
    updates, log_time = changes(release, info["name"][:10])
    known, nvd, kev_version = data_sources()
    source = {"release": release["tag_name"], "logTime": log_time, "kevVersion": kev_version,
              "kevCount": len(known), "nvdCount": len(nvd)}
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        output = Path(tmp) / "data"
        output.mkdir()
        build(directory, output, updates, known, nvd, source, dt.datetime.now(UTC))
        dest = SITE / "data"
        if dest.exists():
            dest.rename(Path(tmp) / "previous")
        try:
            output.rename(dest)
        except OSError:
            if (Path(tmp) / "previous").exists():
                (Path(tmp) / "previous").rename(dest)
            raise
    for old in CACHE.glob("base-v1-????-??-??"):
        if old != directory:
            shutil.rmtree(old)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["prepare", "prepared"], help="CI 分步获取基线版本和构建数据")
    sync(parser.parse_args().mode)
