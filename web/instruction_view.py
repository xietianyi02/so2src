"""Paged view of the immutable instruction ledger for one verified candidate."""

from html import escape
import json
from urllib.parse import urlencode

PAGE_SIZE = 80


def render(path, job, turn, query):
    page = int(query.get("page", ["1"])[0])
    if page < 1:
        raise ValueError("页码必须为正数")
    mode = query.get("mode", ["all"])[0]
    if mode not in ("diff", "all"):
        raise ValueError("未知筛选项")
    addr = query.get("address", [""])[0].strip()
    start = int(addr, 16) if addr else 0
    if not 0 <= start < 2**64:
        raise ValueError("无效的虚拟地址")
    rows = []
    total = 0
    with path.open() as f:
        for line in f:
            row = json.loads(line)
            if (mode == "diff" and row["equal"]) or int(row["address"], 16) < start:
                continue
            if (page - 1) * PAGE_SIZE <= total < page * PAGE_SIZE:
                values = (
                    row["address"],
                    row["original"],
                    row["instruction"],
                    row["candidate"],
                    row["candidateInstruction"],
                )
                cells = "".join(
                    f"<td class='mono'>{escape(v or '—')}</td>" for v in values
                )
                state = "一致" if row["equal"] else "差异"
                style = "" if row["equal"] else " amber"
                rows.append(
                    f'<tr>{cells}<td><span class="badge{style}">{state}</span></td></tr>'
                )
            total += 1
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)

    def url(p, m):
        return "?" + escape(
            urlencode(dict(id=job["id"], turn=turn, page=p, mode=m, address=addr)),
            quote=True,
        )

    def link(title, p, m):
        return f'<a class="btn" href="{url(p,m)}">{title}</a>'

    def filter_link(title, key):
        current = ' aria-current="page"' if mode == key else ""
        return f'<a href="{url(1, key)}"{current}>{title}</a>'

    controls = filter_link("全部指令", "all") + filter_link("仅看差异", "diff")
    navigation = (link("上一页", page - 1, mode) if page > 1 else "") + (
        link("下一页", page + 1, mode) if page < pages else ""
    )
    if page > pages:
        raise ValueError("页码超出范围")
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/ui.css"><title>逐指令对照 · 第 {turn} 轮</title></head><body><main class="ledger">
<a class="linkbtn" href="/#job/{job['id']}">← 返回单库运行</a>
<header class="heading"><div><h1>逐指令对照</h1><p>{escape(job['name'])} · 第 {turn} 轮 · 同一 ELF 虚拟地址</p></div></header>
<section class="panel"><div class="ledger-tools"><nav class="flow-tabs" aria-label="筛选指令">{controls}</nav><form method="get">
<input type="hidden" name="id" value="{job['id']}"><input type="hidden" name="turn" value="{turn}">
<input type="hidden" name="mode" value="{mode}"><label>起始地址 <input class="input mono" name="address" placeholder="0x34b0" value="{escape(addr,quote=True)}"></label>
<button class="btn primary">定位</button></form></div>
<div class="table-scroll" tabindex="0" role="region" aria-label="逐指令对照表"><table><thead><tr><th>虚拟地址</th><th>原库编码</th><th>原库指令</th><th>重编编码</th><th>重编指令</th><th>结果</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="6">当前筛选范围内没有记录。</td></tr>'}</tbody></table></div>
<nav class="pagination" aria-label="指令分页"><span>{'全部' if mode=='all' else '差异'} · {total:,} 行 · 第 {page} / {pages} 页</span>{navigation}</nav>
</section></main></body></html>"""
