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
  :root { --bg:#0b1020; --panel:#121a36; --line:#25315e; --text:#e8edff; --muted:#98a4cc; --accent:#6c8cff; --teal:#3dd6a3; }
  * { box-sizing: border-box; }
  body { margin:0; background:radial-gradient(1100px 650px at 12% -10%, #1b2a5e 0%, #0b1020 58%) fixed; color:var(--text);
         font-family: system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height:1.55; }
  .wrap { max-width: 980px; margin: 0 auto; padding: 26px 20px 60px; }
  .top { display:flex; justify-content:space-between; align-items:center; gap:14px; flex-wrap:wrap; margin-bottom:18px; }
  .brand { display:flex; align-items:center; gap:10px; font-weight:800; letter-spacing:-0.01em; font-size:18px; }
  .logo { width:34px; height:34px; border-radius:9px; display:grid; place-items:center; color:#06101f; font-family:ui-monospace,monospace;
          background:linear-gradient(135deg,#5b7cff,#3dd6a3); font-weight:800; }
  .btn { display:inline-block; padding:9px 16px; border-radius:9px; font-weight:700; text-decoration:none; font-size:14px;
         background:linear-gradient(135deg,#5b7cff,#6c5cff); color:#fff; border:1px solid transparent; }
  .btn.alt { background:transparent; border-color:var(--line); color:var(--text); }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:24px 26px; box-shadow:0 24px 60px rgba(0,0,0,0.35); }
  .banner { background:rgba(108,140,255,0.1); border:1px solid rgba(108,140,255,0.3); border-radius:10px; padding:10px 14px;
            font-size:13px; color:#c7d2ff; margin-bottom:16px; }
  .client { color:var(--teal); font-weight:700; }
  h1 { font-size:26px; line-height:1.15; margin:0 0 6px; }
  .report h2 { font-size:19px; margin:22px 0 8px; padding-bottom:6px; border-bottom:1px solid var(--line); }
  .report h3 { font-size:15px; margin:16px 0 6px; }
  .report p { margin:8px 0; color:#d5ddf8; }
  .report ul, .report ol { padding-left:22px; margin:8px 0; }
  .report li { margin:4px 0; color:#d5ddf8; }
  .report code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12.5px; background:rgba(108,140,255,0.14);
                 border:1px solid rgba(108,140,255,0.28); padding:1px 5px; border-radius:5px; }
  .report pre { background:#0a1128; border:1px solid var(--line); padding:12px; border-radius:9px; overflow-x:auto; }
  .report pre code { background:transparent; border:none; padding:0; }
  .report hr { border:none; border-top:1px solid var(--line); margin:20px 0; }
  .report em { color:var(--muted); }
  .table-wrap { overflow-x:auto; }
  .report table { width:100%; border-collapse:collapse; font-size:12.5px; margin:10px 0; }
  .report th { text-align:left; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.04em; padding:8px 10px;
               border-bottom:1px solid var(--line); white-space:nowrap; }
  .report td { padding:8px 10px; border-bottom:1px solid rgba(37,49,94,0.6); vertical-align:top; }
  .foot { margin-top:22px; color:var(--muted); font-size:12px; text-align:center; }
  .error { text-align:center; padding:60px 20px; }
  a { color:var(--accent); }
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
        f'<span class="client">Prepared for {_esc(client_name)}</span> &nbsp;·&nbsp; ' if client_name else ""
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
    <div class="brand"><span class="logo">K</span> Kavach AI</div>
    <div>
      <a class="btn" href="{_esc(share_prefix)}/pdf">Download PDF</a>
    </div>
  </div>
  <div class="card">
    <div class="banner">{client_label}Prepared by <strong>{_esc(org_name)}</strong> · Shared read-only link · Confidential</div>
    <h1>{_esc(incident.title)}</h1>
    <div class="report">
      {markdown_to_html(report_markdown)}
    </div>
  </div>
  <div class="foot">Confidential report shared via Kavach AI · evidence-backed, deterministically detected.</div>
</div>
</body>
</html>"""


def render_error_page(title: str, message: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" /><title>{_esc(title)}</title><style>{_PAGE_CSS}</style></head>
<body><div class="wrap"><div class="card error"><div class="brand" style="justify-content:center;margin-bottom:14px;"><span class="logo">K</span> Kavach AI</div>
<h1>{_esc(title)}</h1><p style="color:var(--muted)">{_esc(message)}</p></div></div></body></html>"""
