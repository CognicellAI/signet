"""Read-only loopback Demo Overview & Launchpad page for FinBrief + Signet Wallets."""
import json
import sys
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

STYLE = """
*{box-sizing:border-box}
html{background:#f5f3ed;color:#1d3430;font:16px/1.55 system-ui,sans-serif}
body{max-width:940px;margin:auto;padding:32px 24px 56px}
header{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid #b9c4bc;padding-bottom:14px;gap:16px;flex-wrap:wrap}
header strong{letter-spacing:.03em;font-size:15px}
h1{font:clamp(32px,4.5vw,48px)/1.08 Georgia,serif;margin:26px 0 10px}
h2{font:22px Georgia,serif;margin:0 0 10px}
.lead{font-size:18px;color:#354c46;max-width:760px;margin:0 0 22px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:16px;margin:20px 0}
article{background:white;border:1px solid #cbd2c9;border-radius:10px;padding:20px}
.pill{display:inline-block;font-size:12px;font-weight:650;letter-spacing:.04em;text-transform:uppercase;color:#174c41;background:#e6efe9;padding:3px 9px;border-radius:99px;margin-bottom:8px}
.pill.warn{color:#7e2f24;background:#f7e8e5}
a.btn{display:inline-block;background:#174c41;color:white;text-decoration:none;padding:10px 16px;border-radius:6px;font-weight:550;margin-top:8px}
a.btn.alt{background:#2d4a5a}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;overflow-wrap:anywhere}
ol{padding-left:20px;margin:8px 0 0}
li{margin:10px 0}
table{width:100%;border-collapse:collapse;font-size:14.5px;margin-top:6px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #e2e6df;vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#52655d}
details{margin-top:8px}
summary{cursor:pointer;font-weight:600;color:#174c41}
.quiet{font-size:14px;color:#52655d}
code{background:#eef1ec;padding:1px 5px;border-radius:4px;font-size:13px}
"""


class OverviewHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        cfg = self.server.config
        if self.headers.get("Host") != urlsplit(cfg["origin"]).netloc:
            self.send_error(400)
            return
        if self.path != "/":
            self.send_error(404)
            return

        app_url = cfg["app_origin"]
        wallet_url = cfg["wallet_ui"]
        logins = cfg["logins"]

        login_rows = ""
        for person, label in [("alice", "Alice · Acme Corp"), ("carol", "Carol · Beta Corp")]:
            login_rows += (
                f"<tr><td><strong>{escape(label)}</strong></td>"
                f"<td class='mono'>{escape(logins['app'][person])}</td>"
                f"<td class='mono'>{escape(logins['wallet'][person])}</td></tr>"
            )
        login_rows += (
            "<tr><td><strong>Scheduler operator</strong> <span class='quiet'>(FinBrief only)</span></td>"
            f"<td class='mono'>{escape(logins['app']['ops'])}</td>"
            "<td class='quiet'>n/a (no wallet access)</td></tr>"
        )

        html = f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Signet · FinBrief Demo Overview</title>
<style>{STYLE}</style>
<header>
  <strong>SIGNET v3 · A2A 1.0 WALLET AGENT DEMO</strong>
  <span class="mono">{escape(cfg['mode_label'])}</span>
</header>
<main>
  <h1>FinBrief Weekly Close Demo</h1>
  <p class="lead">
    <strong>FinBrief</strong> is a third-party financial review SaaS operated by Bob.
    <strong>Alice (Acme)</strong> and <strong>Carol (Beta)</strong> each keep their AWS S3 keys inside their own
    Signet Wallet Agent and grant FinBrief’s single shared agent bounded, revocable access over A2A 1.0.
  </p>

  <div class="grid">
    <article>
      <span class="pill">Separate App #1</span>
      <h2>FinBrief SaaS</h2>
      <p>Customer reporting portal &amp; background scheduler. Holds <strong>zero</strong> AWS S3 keys and <strong>zero</strong> wallet owner tokens.</p>
      <p class="mono">{escape(app_url)}</p>
      <a class="btn" href="{escape(app_url)}" target="_blank" rel="noopener">Open FinBrief App</a>
    </article>

    <article>
      <span class="pill warn">Separate App #2</span>
      <h2>Signet Wallet UI</h2>
      <p>Independent owner boundary for Alice &amp; Carol. Confirms Connect, approves grants, views audit logs, and revokes access.</p>
      <p class="mono">{escape(wallet_url)}</p>
      <a class="btn alt" href="{escape(wallet_url)}" target="_blank" rel="noopener">Open Signet Wallet</a>
    </article>
  </div>

  <article>
    <h2>Run the 5-Step Live Walkthrough</h2>
    <p class="quiet">Tip: Open <strong>Carol</strong> in a separate browser profile or Private/Incognito window so Alice and Carol keep independent browser sessions. Use a third tab for <strong>Scheduler operator</strong> on FinBrief.</p>
    <ol>
      <li><strong>Browser-Mediated Connect:</strong> Sign into FinBrief as <strong>Alice</strong> and click <em>Connect Signet</em>. Her browser hands off to the Signet Wallet UI showing the verified app origin and <code>alice@acme.com</code>. Confirm—FinBrief links her wallet with <strong>0/4 links issued</strong> and zero file access.</li>
      <li><strong>Approve a Bounded 30-Day Grant:</strong> Click <em>Enable Weekly Close Review</em>. Signet pauses at <code>TASK_STATE_AUTH_REQUIRED</code> and asks: <em>“Allow FinBrief’s agent to get up to 4 download links for weekly-close.csv over 30 days?”</em> Approve once.</li>
      <li><strong>Week 1 Finding (No Keys Shared):</strong> Signet mints a 60-second SigV4 link (<code>1/4</code>), FinBrief fetches <code>weekly-close.csv</code> directly from storage, and Bob’s agent reports <strong>Receivables −$18,400</strong>.</li>
      <li><strong>Sign Out &amp; Watch Autonomous Runs:</strong> Onboard <strong>Carol</strong> (<code>Inventory +$7,300</code>) in a private window, then sign both customers out. Every demo week (<code>{int(cfg['week_seconds'])}s</code>), the scheduler updates both counters (<code>2/4</code>) and Alice’s next finding detects the changed CSV (<strong>Duplicate_Invoice_4081 +$24,200</strong>).</li>
      <li><strong>Instant Revocation + Customer Isolation:</strong> Open Alice’s Signet Wallet and click <em>Revoke access</em>. Alice’s next scheduled run fails closed (<code>TASK_STATE_REJECTED</code>, stuck at <code>2/4</code>), while Carol’s authorized run advances cleanly to <code>3/4</code>.</li>
    </ol>
  </article>

  <article>
    <h2>What Lives Where (Trust Boundaries)</h2>
    <table>
      <thead>
        <tr><th>Component</th><th>Origin / Identity</th><th>Holds</th><th>Never Sees</th></tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>FinBrief App</strong></td>
          <td class="mono">{escape(app_url)}</td>
          <td>Customer sessions, job schedule, dated findings, wallet DIDs</td>
          <td>Alice/Carol S3 keys, Signet <code>owner.token</code></td>
        </tr>
        <tr>
          <td><strong>Signet Wallet UI &amp; Core</strong></td>
          <td class="mono">{escape(wallet_url)}</td>
          <td>Sealed S3 keys (<code>wallet.age</code>), grants, tasks, <code>owner.token</code></td>
          <td>FinBrief session cookies or other customer data</td>
        </tr>
        <tr>
          <td><strong>Bob’s Shared Agent</strong></td>
          <td class="mono">{escape(cfg['agent_did'])}</td>
          <td>Single <code>did:webvh</code> signing identity across customers</td>
          <td>Raw customer S3 keys (requests signed per job)</td>
        </tr>
      </tbody>
    </table>
  </article>

  <article>
    <h2>Disposable Demo Credentials</h2>
    <p class="quiet">Generated fresh for this run (no wallet <code>owner.token</code> or S3 secrets are exposed here).</p>
    <details>
      <summary>Show demo passwords for FinBrief &amp; Signet Wallet</summary>
      <table>
        <thead><tr><th>Account</th><th>FinBrief Password</th><th>Wallet UI Password</th></tr></thead>
        <tbody>{login_rows}</tbody>
      </table>
    </details>
  </article>
</main>
</html>
"""
        raw = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    cfg = json.loads(Path(sys.argv[1]).read_text())
    parsed = urlsplit(cfg["origin"])
    srv = ThreadingHTTPServer(("127.0.0.1", parsed.port), OverviewHandler)
    srv.config = cfg
    srv.serve_forever()
