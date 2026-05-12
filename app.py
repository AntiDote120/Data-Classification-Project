"""Minimal web application for the Secure Data Classification & Labelling system.

The app uses only Python's standard library so it is easy to run during a B.Tech
project demo without configuring a heavy framework.
"""

from __future__ import annotations

from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import parse_qs

from secure_data_classifier.audit import AuditEvent, AuditLog
from secure_data_classifier.classifier import DataClassifier

HOST = "127.0.0.1"
PORT = 8000
DATA_DIR = Path("data")
AUDIT_DB = DATA_DIR / "audit.db"

classifier = DataClassifier()
audit_log = AuditLog(AUDIT_DB)


class ClassificationHandler(BaseHTTPRequestHandler):
    """HTTP handler for paste-and-classify workflow."""

    def do_GET(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path == "/api/audit":
            self._send_json(audit_log.latest())
            return
        self._send_html(render_page())

    def do_POST(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path != "/classify":
            self.send_error(404, "Not found")
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = self.rfile.read(length).decode("utf-8")
        form = parse_qs(payload)
        text = form.get("text", [""])[0]
        document_name = form.get("document_name", ["pasted-document"])[0] or "pasted-document"
        actor = form.get("actor", ["web-user"])[0] or "web-user"
        result = classifier.classify(text)
        audit_log.record(
            AuditEvent(
                actor=actor,
                action="CLASSIFY",
                document_name=document_name,
                label=result.label,
                score=result.score,
                content_hash=result.content_hash,
            )
        )
        self._send_html(render_page(result.to_dict(), classifier.masked_text(text), document_name))

    def _send_html(self, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _send_json(self, payload: object) -> None:
        encoded = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def render_page(result: dict[str, object] | None = None, masked_text: str = "", document_name: str = "") -> str:
    result_html = ""
    if result:
        findings = result.get("findings", [])
        controls = result.get("controls", [])
        result_html = f"""
        <section class="card result {escape(str(result['label'])).lower()}">
          <h2>Classification Result</h2>
          <div class="badge">{escape(str(result['label']))}</div>
          <p>{escape(str(result['summary']))}</p>
          <p><strong>Risk score:</strong> {escape(str(result['score']))}/100 &nbsp; <strong>Confidence:</strong> {escape(str(result['confidence']))}</p>
          <h3>Detected Findings</h3>
          <ul>{''.join(f'<li><strong>{escape(str(f["rule_name"]))}</strong>: {escape(str(f["value_masked"]))}</li>' for f in findings) or '<li>No sensitive patterns detected.</li>'}</ul>
          <h3>Security Controls</h3>
          <ul>{''.join(f'<li>{escape(str(control))}</li>' for control in controls)}</ul>
          <h3>Masked Preview</h3>
          <pre>{escape(masked_text)}</pre>
        </section>
        """
    audit_rows = audit_log.latest(8)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Secure Data Classification & Labelling</title>
  <style>
    body {{ margin: 0; font-family: Arial, sans-serif; background: #f5f7fb; color: #172033; }}
    header {{ background: linear-gradient(120deg, #102a43, #2563eb); color: white; padding: 2rem; }}
    main {{ max-width: 1100px; margin: -1rem auto 2rem; padding: 0 1rem; }}
    .card {{ background: white; border-radius: 16px; box-shadow: 0 8px 30px #102a431f; margin: 1rem 0; padding: 1.5rem; }}
    label {{ display: block; font-weight: 700; margin-top: 1rem; }}
    input, textarea {{ box-sizing: border-box; width: 100%; padding: .8rem; border: 1px solid #ccd6e0; border-radius: 10px; margin-top: .35rem; }}
    textarea {{ min-height: 190px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
    button {{ background: #2563eb; border: 0; color: white; padding: .85rem 1.2rem; border-radius: 10px; font-weight: 700; margin-top: 1rem; cursor: pointer; }}
    .badge {{ display: inline-block; border-radius: 999px; padding: .5rem 1rem; background: #102a43; color: white; font-weight: 800; letter-spacing: .08em; }}
    .restricted .badge {{ background: #b91c1c; }} .confidential .badge {{ background: #b45309; }} .internal .badge {{ background: #1d4ed8; }}
    pre {{ white-space: pre-wrap; background: #0f172a; color: #e2e8f0; padding: 1rem; border-radius: 12px; }}
    table {{ width: 100%; border-collapse: collapse; }} th, td {{ border-bottom: 1px solid #e2e8f0; padding: .65rem; text-align: left; }}
  </style>
</head>
<body>
  <header>
    <h1>Secure Data Classification & Labelling System</h1>
    <p>Detect PII, credentials, financial identifiers, and business-sensitive text; assign a sensitivity label; recommend controls; and keep an audit trail.</p>
  </header>
  <main>
    <section class="card">
      <h2>Classify a Document</h2>
      <form method="post" action="/classify">
        <label>Actor</label><input name="actor" value="student-demo">
        <label>Document Name</label><input name="document_name" value="{escape(document_name or 'sample.txt')}">
        <label>Document Text</label><textarea name="text" placeholder="Paste document content here..."></textarea>
        <button type="submit">Classify & Label</button>
      </form>
    </section>
    {result_html}
    <section class="card">
      <h2>Recent Audit Events</h2>
      <table><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Document</th><th>Label</th><th>Score</th></tr></thead>
      <tbody>{''.join(f'<tr><td>{escape(str(row["timestamp_utc"]))}</td><td>{escape(str(row["actor"]))}</td><td>{escape(str(row["document_name"]))}</td><td>{escape(str(row["label"]))}</td><td>{escape(str(row["score"]))}</td></tr>' for row in audit_rows) or '<tr><td colspan="5">No events yet.</td></tr>'}</tbody></table>
    </section>
  </main>
</body>
</html>"""


def run() -> None:
    server = ThreadingHTTPServer((HOST, PORT), ClassificationHandler)
    print(f"Secure Data Classification app running at http://{HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    run()
