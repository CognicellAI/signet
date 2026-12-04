"""Loopback S3 GET fixture. Each object has its own SigV4 credentials and evolving weekly CSVs."""
import datetime
import hashlib
import hmac
import json
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def verify_sigv4_get(
    path_with_query: str,
    host_header: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
) -> tuple[bool, str]:
    """Verify AWS Signature Version 4 HMAC-SHA256 + expiry on presigned S3 GET requests."""
    parsed = urllib.parse.urlsplit(path_with_query)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    needed = [
        "X-Amz-Algorithm",
        "X-Amz-Credential",
        "X-Amz-Date",
        "X-Amz-Expires",
        "X-Amz-SignedHeaders",
        "X-Amz-Signature",
    ]
    for k in needed:
        if k not in qs:
            return False, f"Missing {k}"
    if qs["X-Amz-Algorithm"][0] != "AWS4-HMAC-SHA256":
        return False, "Unsupported algorithm"

    amz_date = qs["X-Amz-Date"][0]
    if any(len(qs[k]) != 1 for k in needed) or qs["X-Amz-SignedHeaders"] != ["host"]:
        return False, "Invalid signed parameters"
    try:
        expires = int(qs["X-Amz-Expires"][0])
        signed_at = datetime.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return False, "Malformed X-Amz-Date"
    now = datetime.datetime.now(datetime.timezone.utc)
    if not (1 <= expires <= 604800 and 0 <= (now - signed_at).total_seconds() <= expires):
        return False, "Presigned URL expired"

    cred_parts = qs["X-Amz-Credential"][0].split("/")
    if len(cred_parts) != 5 or cred_parts[0] != access_key or cred_parts[1:5] != [amz_date[:8], region, "s3", "aws4_request"]:
        return False, "Credential scope mismatch"
    date_stamp = cred_parts[1]
    scope = "/".join(cred_parts[1:])

    pairs = []
    for k, vals in qs.items():
        if k == "X-Amz-Signature":
            continue
        for v in vals:
            pairs.append((k, v))
    pairs.sort()
    encode = lambda s: urllib.parse.quote(s, safe="-_.~")
    canonical_query = "&".join(f"{encode(k)}={encode(v)}" for k, v in pairs)
    canonical_headers = f"host:{host_header.lower()}\n"
    canonical_request = (
        f"GET\n{parsed.path}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    )
    hashed_req = hashlib.sha256(canonical_request.encode()).hexdigest()
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashed_req}"

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_key).encode(), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    expected_sig = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected_sig, qs["X-Amz-Signature"][0]):
        return False, "SignatureDoesNotMatch"
    return True, "OK"


class Storage(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Presigned query strings are bearer credentials.

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        item = self.server.objects.get(path)
        if not item or not verify_sigv4_get(self.path, self.headers.get("Host", ""), item["access_key"], item["secret_key"])[0]:
            self.send_error(403)
            return
        with self.server.lock:
            versions = item.get("versions") or [item["csv"]]
            index = min(item.get("reads", 0), len(versions) - 1)
            item["reads"] = item.get("reads", 0) + 1
            data = versions[index].encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/csv")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    config = json.loads(Path(sys.argv[1]).read_text())
    server = ThreadingHTTPServer(("127.0.0.1", config["port"]), Storage)
    server.objects = config["objects"]
    server.lock = threading.Lock()
    server.serve_forever()
