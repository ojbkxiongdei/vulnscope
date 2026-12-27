"""在发布前逐条校验静态索引和详情。"""
import base64
from collections import Counter
import gzip
import json
from pathlib import Path

from sync import SITE, bucket, index_row


def read(path: Path):
    body = path.read_text("ascii")
    prefix = f'VulnData("{path.stem}","'
    suffix = '");\n'
    if not body.startswith(prefix) or not body.endswith(suffix):
        raise ValueError(f"{path.name} 格式不符")
    compressed = base64.b64decode(body[len(prefix):-len(suffix)], validate=True)
    return json.loads(gzip.decompress(compressed))


def verify():
    folder = SITE / "data"
    info, rows = read(folder / "latest.js")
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
    verify()
