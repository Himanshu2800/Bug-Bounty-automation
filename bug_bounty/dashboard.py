"""A minimal, self-contained static HTML dashboard: one file, no external JS/CSS/CDN, no server.
Enough to eyeball the severity/category/host distribution and filter/sort in a browser; the
Markdown/JSON report remains the detailed, per-finding artifact (evidence, full reproduction).
"""
from __future__ import annotations

import html as _html

from .store import Store
from .triage import build_groups, summary
from .util import utcnow

SEV_COLOR = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#0369a1", "info": "#475569"}

TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:2rem;background:#0b1020;color:#e2e8f0}}
h1{{font-weight:600;margin-bottom:.25rem}} .muted{{color:#94a3b8}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0 1.5rem}}
.card{{background:#111827;border-radius:10px;padding:.75rem 1.25rem;min-width:100px;text-align:center}}
.card b{{display:block;font-size:1.5rem}}
table{{width:100%;border-collapse:collapse;font-size:0.9rem}}
th,td{{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #1f2937}}
th{{cursor:pointer;color:#93c5fd;user-select:none;white-space:nowrap}}
tr:hover{{background:#111827}}
.badge{{display:inline-block;padding:.1rem .55rem;border-radius:999px;font-size:.78rem;color:#fff;white-space:nowrap}}
input#q{{background:#111827;color:#e2e8f0;border:1px solid #1f2937;border-radius:8px;padding:.5rem .7rem;
        width:100%;max-width:420px;margin-bottom:1rem;font-size:.95rem}}
</style></head><body>
<h1>{title}</h1>
<div class="muted">Generated {generated} &middot; {groups} issue groups from {findings} findings &middot;
automated leads, not confirmed vulnerabilities</div>
<div class="cards">{cards}</div>
<input id="q" placeholder="Filter by title, category, host...">
<table id="t"><thead><tr>
<th data-k="0">Score</th><th data-k="1">Severity</th><th>Title</th><th>Category</th><th>Status</th><th>Affected</th>
</tr></thead><tbody>{rows}</tbody></table>
<script>
var q = document.getElementById('q');
q.addEventListener('input', function() {{
  var v = q.value.toLowerCase();
  document.querySelectorAll('#t tbody tr').forEach(function(tr) {{
    tr.style.display = tr.textContent.toLowerCase().indexOf(v) !== -1 ? '' : 'none';
  }});
}});
document.querySelectorAll('#t th[data-k]').forEach(function(th) {{
  th.addEventListener('click', function() {{
    var idx = parseInt(th.dataset.k, 10);
    var dir = th.dataset.dir = (th.dataset.dir === 'asc' ? 'desc' : 'asc');
    var rows = Array.from(document.querySelectorAll('#t tbody tr'));
    rows.sort(function(a, b) {{
      var av = a.children[idx].dataset.sort, bv = b.children[idx].dataset.sort;
      var cmp = isNaN(av) ? av.localeCompare(bv) : (parseFloat(av) - parseFloat(bv));
      return dir === 'asc' ? cmp : -cmp;
    }});
    var tbody = document.querySelector('#t tbody');
    rows.forEach(function(r) {{ tbody.appendChild(r); }});
  }});
}});
</script>
</body></html>"""


def _row(g: dict) -> str:
    color = SEV_COLOR.get(g["severity"], "#475569")
    affected = ", ".join(g["affected"][:3]) + (f" +{len(g['affected']) - 3}" if len(g["affected"]) > 3 else "")
    new = " <b style='color:#22c55e'>NEW</b>" if g.get("is_new") else ""
    return (f"<tr><td data-sort='{g['score']}'>{g['score']}</td>"
           f"<td data-sort='{g['severity']}'><span class='badge' style='background:{color}'>{_html.escape(g['severity'])}</span></td>"
           f"<td>{_html.escape(g['title'])}{new}</td><td>{_html.escape(g['category'])}</td>"
           f"<td>{_html.escape(g['status'])}</td><td class='muted'>{_html.escape(affected)}</td></tr>")


def render_dashboard(store: Store, program: str, run_id: int | None = None) -> str:
    groups = build_groups(store, run_id=run_id)
    s = summary(store, groups)
    cards = "".join(f"<div class='card'><b>{n}</b>{sev}</div>" for sev, n in s["by_severity"].items() if n)
    rows = "".join(_row(g) for g in groups)
    return TEMPLATE.format(
        title=_html.escape(f"Dashboard: {program}"), generated=utcnow(), groups=s["groups"], findings=s["findings"],
        cards=cards or "<div class='muted'>No findings yet.</div>",
        rows=rows or "<tr><td colspan='6' class='muted'>No findings yet.</td></tr>")
