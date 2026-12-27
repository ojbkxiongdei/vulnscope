"""在发布前逐条校验静态索引和详情。"""
import argparse
import base64
from collections import Counter
import gzip
import json
from pathlib import Path

if __package__:
    from .sync import SITE, bucket, index_row
else:
    from sync import SITE, bucket, index_row


def read(path: Path):
    body = path.read_text("ascii")
    prefix = f'VulnData("{path.stem}","'
    suffix = '");\n'
    if not body.startswith(prefix) or not body.endswith(suffix):
        raise ValueError(f"{path.name} 格式不符")
    compressed = base64.b64decode(body[len(prefix):-len(suffix)], validate=True)
    return json.loads(gzip.decompress(compressed))


def verify_zh(row):
    zh = row.get("zh", {})
    for field in ("description", "solutions", "workarounds", "excerpt", "kev"):
        if field not in row:
            continue
        raw = row[field][1] if field == "kev" else row[field]
        target = zh.get(field)
        if isinstance(raw, list):
            valid = isinstance(target, list) and len(target) == len(raw) and all(
                isinstance(t, str) and (t.strip() or not s.strip()) for s, t in zip(raw, target))
        else:
            valid = isinstance(target, str) and (target.strip() or not raw.strip())
        if not valid:
            raise ValueError(f"{row['id']} 译文缺失或错位：{field}")


def verify(require_zh=False):
    folder = SITE / "data"
    info, rows = read(folder / "latest.js")
    if require_zh and info.get("translation", {}).get("count") != info["total"]:
        raise ValueError("中文译文总数与原文不符")
    index = {row[0]: row for row in rows}
    for batch in info["batches"]:
        for row in read(folder / (batch + ".js")):
            if row[0] in index:
                raise ValueError(f"{row[0]} 索引重复")
            index[row[0]] = row
    if len(index) != info["total"]:
        raise ValueError("索引条数与总数不符")
    stats = Counter()
    for path in folder.glob("[0-9]*.js"):
        for key, row in read(path).items():
            if require_zh:
                verify_zh(row)
                stats["中英对照"] += 1
            if path.stem != bucket(key) or index.pop(key, None) != index_row(row):
                raise ValueError(f"{key} 详情和索引不符")
            if row.get("excerpt") and row["excerpt"] not in row["description"]:
                raise ValueError(f"{key} 摘录和原文不符")
            stats["描述原文"] += bool(row["description"])
            stats["修复字段"] += bool(row["solutions"])
            stats["修复摘录"] += bool(row.get("excerpt"))
            stats["补丁链接"] += index_row(row)[6] == 1
            stats["KEV"] += bool(row.get("kev"))
    if index:
        raise ValueError(f"缺少 {len(index)} 条详情")
    print("校验通过", info["total"], dict(stats))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-zh", action="store_true")
    verify(parser.parse_args().require_zh)
