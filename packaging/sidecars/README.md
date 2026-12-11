Each route directory provides a Compose overlay and Helm values. Tunnels connect
directly to the wallet listener on `127.0.0.1:8090` (shared network namespace);
the Caddy route terminates public TLS on ports 80/443 and forwards the same
filtered path set. Named tunnels need only outbound connectivity. Mount wallet
files into the wallet container only. The operator guide covers hostname,
credential, routing, and storage prerequisites.
[Packaged hosting](../../docs/manual/field-guides/hosting-packaged.md)
