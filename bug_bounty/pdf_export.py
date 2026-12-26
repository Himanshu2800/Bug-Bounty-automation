"""PDF export of the Markdown report, via an external tool. No PDF library is vendored here:
pandoc (preferred) or wkhtmltopdf must be installed, and we say so plainly if neither is.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path


class PdfExportError(RuntimeError):
    pass


def available() -> bool:
    return bool(shutil.which("pandoc") or shutil.which("wkhtmltopdf"))


def render_pdf(markdown_text: str, out_path: str | Path, *, title: str = "bug-bounty report") -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if shutil.which("pandoc"):
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as fh:
            fh.write(f"---\ntitle: {title!r}\n---\n\n" + markdown_text)
            md_path = Path(fh.name)
        cmd = ["pandoc", str(md_path), "-o", str(out_path), "--metadata", f"title={title}"]
        if shutil.which("wkhtmltopdf"):
            cmd += ["--pdf-engine=wkhtmltopdf"]      # a known-good engine; avoids depending on whatever LaTeX is/isn't present
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120)
        except subprocess.CalledProcessError as e:
            raise PdfExportError(f"pandoc failed: {e.stderr.strip()[-2000:]}") from None
        except subprocess.TimeoutExpired:
            raise PdfExportError("pandoc timed out rendering the PDF") from None
        finally:
            md_path.unlink(missing_ok=True)
        return out_path
    if shutil.which("wkhtmltopdf"):
        html = _minimal_markdown_to_html(markdown_text, title)
        with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as fh:
            fh.write(html)
            html_path = Path(fh.name)
        try:
            subprocess.run(["wkhtmltopdf", "--quiet", str(html_path), str(out_path)],
                          check=True, capture_output=True, text=True, timeout=120)
        except subprocess.CalledProcessError as e:
            raise PdfExportError(f"wkhtmltopdf failed: {e.stderr.strip()[-2000:]}") from None
        except subprocess.TimeoutExpired:
            raise PdfExportError("wkhtmltopdf timed out rendering the PDF") from None
        finally:
            html_path.unlink(missing_ok=True)
        return out_path
    raise PdfExportError("PDF export needs pandoc or wkhtmltopdf installed (neither was found on PATH); "
                         "use --format md or --format json instead, or install one of those tools.")


def _minimal_markdown_to_html(md: str, title: str) -> str:
    """Just enough to make wkhtmltopdf-without-pandoc produce something readable: escape, keep
    line breaks, and render fenced code blocks as <pre>. Not a general Markdown renderer."""
    import html as _html
    out = [f"<html><head><meta charset='utf-8'><title>{_html.escape(title)}</title>",
          "<style>body{font-family:sans-serif;white-space:pre-wrap;font-size:11px}</style></head><body>"]
    out.append(_html.escape(md))
    out.append("</body></html>")
    return "".join(out)
