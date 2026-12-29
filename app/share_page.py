"""Public (tokenised) report page + a small, safe Markdown -> HTML converter.

Security: every piece of untrusted text is HTML-escaped before any markup is
added. Only http(s) links are linkified. The page is served with a restrictive
CSP and no scripts.
"""
from __future__ import annotations

import html as html_lib
import re
from typing import Any, Optional


def _esc(value: Any) -> str:
    return html_lib.escape("" if value is None else str(value), quote=True)


def _inline(text: str) -> str:
    """Inline markdown on already-escaped text."""
    codes: list[str] = []

    def _stash(match: re.Match) -> str:
        codes.append("<code>" + match.group(1) + "</code>")
        return f"\x00{len(codes) - 1}\x00"

    out = re.sub(r"`([^`]+)`", _stash, text)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)", r"\1<em>\2</em>", out)
    out = re.sub(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
        r'<a href="\2" target="_blank" rel="noopener noreferrer">\1</a>',
        out,
    )
    out = re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], out)
    return out


def _split_row(line: str) -> list[str]:
    inner = line.strip().strip("|")
    cells = re.split(r"(?<!\\)\|", inner)
    return [c.strip().replace("\\|", "|") for c in cells]


def markdown_to_html(markdown: str) -> str:
    lines = (markdown or "").replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i = 0
    n = len(lines)
    is_table = lambda l: bool(re.match(r"^\s*\|.*\|\s*$", l))
    is_sep = lambda l: bool(re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", l)) and "-" in l

    while i < n:
        line = lines[i]
        if re.match(r"^\s*```", line):
            i += 1
            buf = []
            while i < n and not re.match(r"^\s*```", lines[i]):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>" + _esc("\n".join(buf)) + "</code></pre>")
            continue
        heading = re.match(r"^(#{1,4})\s+(.*)$", line)
        if heading:
            level = min(len(heading.group(1)) + 1, 5)
            out.append(f"<h{level}>" + _inline(_esc(heading.group(2).strip())) + f"</h{level}>")
            i += 1
            continue
        if re.match(r"^\s*---+\s*$", line):
            out.append("<hr />")
            i += 1
            continue
        if is_table(line) and i + 1 < n and is_sep(lines[i + 1]):
            head = _split_row(line)
            i += 2
            rows = []
            while i < n and is_table(lines[i]):
                rows.append(_split_row(lines[i]))
                i += 1
            parts = ['<div class="table-wrap"><table><thead><tr>']
            parts += [f"<th>{_inline(_esc(c))}</th>" for c in head]
            parts.append("</tr></thead><tbody>")
            for row in rows:
                parts.append("<tr>" + "".join(
                    f"<td>{_inline(_esc(row[c] if c < len(row) else ''))}</td>" for c in range(len(head))
                ) + "</tr>")
            parts.append("</tbody></table></div>")
            out.append("".join(parts))
            continue
        if re.match(r"^\s*[-*]\s+", line):
            items = []
            while i < n and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*]\s+", "", lines[i]))
                i += 1
            out.append("<ul>" + "".join(f"<li>{_inline(_esc(it))}</li>" for it in items) + "</ul>")
            continue
        if re.match(r"^\s*\d+\.\s+", line):
            items = []
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+\.\s+", "", lines[i]))
                i += 1
            out.append("<ol>" + "".join(f"<li>{_inline(_esc(it))}</li>" for it in items) + "</ol>")
            continue
        if not line.strip():
            i += 1
            continue
        para = []
        while (
            i < n
            and lines[i].strip()
            and not re.match(r"^(#{1,4})\s+", lines[i])
            and not re.match(r"^\s*[-*]\s+", lines[i])
            and not re.match(r"^\s*\d+\.\s+", lines[i])
            and not re.match(r"^\s*```", lines[i])
            and not is_table(lines[i])
        ):
            para.append(lines[i])
            i += 1
        out.append("<p>" + _inline(_esc(" ".join(para))) + "</p>")
    return "\n".join(out)


_PAGE_CSS = """
  :root { --paper:#f4f1ea; --paper-2:#ebe7dd; --ink:#111214; --ink-2:#2b2d31; --muted:#666a73; --line:#d5d0c3;
          --line-2:#bdb7a7; --signal:#e0471b; --serif:Georgia,'Iowan Old Style','Times New Roman',serif;
          --sans:'Inter',system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
          --mono:ui-monospace,'SF Mono',Menlo,Consolas,monospace; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--paper); color:var(--ink); font-family:var(--sans); line-height:1.6; -webkit-font-smoothing:antialiased; }
  .wrap { max-width: 1000px; margin: 0 auto; padding: 28px 24px 64px; }
  .top { display:flex; justify-content:space-between; align-items:center; gap:14px; flex-wrap:wrap; padding-bottom:18px; border-bottom:1px solid var(--line); margin-bottom:26px; }
  .brand { display:flex; align-items:center; gap:10px; font-weight:800; letter-spacing:0.16em; font-size:12.5px; color:var(--ink); }
  .logo { width:30px; height:30px; border-radius:4px; display:grid; place-items:center; background:var(--ink); color:var(--paper);
          font-family:var(--serif); font-weight:700; font-size:17px; letter-spacing:0; }
  .top-right { display:flex; align-items:center; gap:14px; flex-wrap:wrap; }
  .top-meta { font-family:var(--mono); font-size:10.5px; letter-spacing:0.08em; text-transform:uppercase; color:var(--muted); }
  .btn { display:inline-flex; align-items:center; gap:7px; height:38px; padding:0 16px; border-radius:6px; font-weight:600; text-decoration:none; font-size:13.5px;
         background:var(--ink); color:var(--paper); border:1px solid var(--ink); }
  .btn:hover { background:#000; }
  .card { background:#fbfaf6; border:1px solid var(--ink); border-radius:10px; padding:28px 30px 26px; box-shadow:12px 12px 0 rgba(17,18,20,0.92); }
  .banner { display:flex; flex-wrap:wrap; gap:6px 14px; align-items:baseline; border-bottom:1px solid var(--line); padding-bottom:14px; margin-bottom:18px;
            font-family:var(--mono); font-size:10.5px; letter-spacing:0.08em; text-transform:uppercase; color:var(--muted); }
  .client { color:var(--signal); font-weight:600; letter-spacing:0.06em; }
  h1 { font-family:var(--serif); font-weight:400; font-size:clamp(26px,3.2vw,38px); line-height:1.1; letter-spacing:-0.02em; margin:0 0 8px; }
  .report { margin-top: 8px; }
  .report h2 { font-family:var(--serif); font-weight:400; font-size:24px; letter-spacing:-0.02em; margin:30px 0 10px; padding-bottom:8px; border-bottom:1px solid var(--line); }
  .report h3 { font-family:var(--sans); font-weight:600; font-size:15px; letter-spacing:-0.01em; margin:20px 0 6px; }
  .report p { margin:9px 0; color:var(--ink-2); font-size:14.5px; }
  .report ul, .report ol { padding-left:22px; margin:9px 0; }
  .report li { margin:5px 0; color:var(--ink-2); font-size:14.5px; }
  .report li::marker { color:var(--signal); font-family:var(--mono); font-size:12px; }
  .report code { font-family:var(--mono); font-size:12px; background:var(--paper-2); border:1px solid var(--line); padding:1px 5px; border-radius:4px; color:#8a2b0d; }
  .report pre { background:var(--paper-2); border:1px solid var(--line); padding:12px 14px; border-radius:7px; overflow-x:auto; }
  .report pre code { background:transparent; border:none; padding:0; color:var(--ink-2); }
  .report hr { border:none; border-top:1px solid var(--line); margin:22px 0; }
  .report em { color:var(--muted); }
  .table-wrap { overflow-x:auto; }
  .report table { width:100%; border-collapse:collapse; font-size:12.5px; margin:12px 0; }
  .report th { text-align:left; color:var(--muted); font-family:var(--mono); font-weight:500; font-size:10px; text-transform:uppercase; letter-spacing:0.09em; padding:9px 10px;
               border-bottom:1px solid var(--ink); white-space:nowrap; }
  .report td { padding:9px 10px; border-bottom:1px solid var(--line); vertical-align:top; color:var(--ink-2); }
  .foot { margin-top:28px; color:var(--muted); font-family:var(--mono); font-size:10.5px; letter-spacing:0.08em; text-transform:uppercase; text-align:center; }
  .error { text-align:center; padding:64px 24px; }
  .error .brand { justify-content:center; margin-bottom:20px; letter-spacing:0.16em; }
  .error h1 { margin-bottom:8px; }
  .error p { color:var(--muted); margin:0; }
  a { color:var(--signal); }
"""


def render_share_page(
    *,
    org_name: str,
    client_name: Optional[str],
    incident: Any,
    report_markdown: str,
    token: str,
    base_url: str = "",
) -> str:
    share_prefix = f"{base_url}/share/{token}"
    client_label = (
        f'<span class="client">Prepared for {_esc(client_name)}</span>' if client_name else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" />
<title>{_esc(incident.title)} — Incident Report</title>
<style>{_PAGE_CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div class="brand"><span class="logo">K</span> KAVACH AI</div>
    <div class="top-right">
      <span class="top-meta">Confidential · shared report</span>
      <a class="btn" href="{_esc(share_prefix)}/pdf">Download PDF</a>
    </div>
  </div>
  <div class="card">
    <div class="banner">{client_label}<span>Prepared by <strong>{_esc(org_name)}</strong></span><span>Read-only link</span></div>
    <h1>{_esc(incident.title)}</h1>
    <div class="report">
      {markdown_to_html(report_markdown)}
    </div>
  </div>
  <div class="foot">Confidential report shared via Kavach AI — evidence-backed, deterministically detected.</div>
</div>
</body>
</html>"""


def render_error_page(title: str, message: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" /><title>{_esc(title)}</title><style>{_PAGE_CSS}</style></head>
<body><div class="wrap"><div class="card error"><div class="brand"><span class="logo">K</span> KAVACH AI</div>
<h1>{_esc(title)}</h1><p>{_esc(message)}</p></div></div></body></html>"""
