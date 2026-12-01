# Proxy support — v1.1.0

User requirement (2026-12-01): choose PAC-based or manually entered company proxy settings; implement, push source and publish rebuilt GitHub Release.

Connection modes: direct; Windows/.NET default proxy (including configured PAC/bypass and environment); explicit HTTP(S) PAC URL evaluated by Windows WinHTTP; manual HTTP(S) CONNECT proxy URL. PAC is evaluated for the connection target URL, never the separate TLS SNI. Proxy resolution failures are errors, not silent direct fallbacks. Use the first PAC-selected proxy; do not try later proxies or DIRECT after failure. Explicit DIRECT/bypass decisions are displayed.

Keep Bouncy Castle TLS inside the CONNECT tunnel to preserve the actual received server chain. Resolve target DNS locally only for direct connections; with a proxy, send the target hostname to CONNECT and report that the actual target IP is unknown. Record the proxy TCP endpoint separately from the requested target. HTTPS proxies use strict outer SslStream verification, independent of the diagnostic inner certificate collection.

Authentication choices: none; Basic username/password after a 407 Basic challenge; current Windows credentials for Negotiate/NTLM only when selected. Credentials remain transient and never enter Target, history, JSON, reports or error text. Handle same-connection multi-round Windows authentication, bounded 407 bodies, limited retries, proxy close/reconnect and response header size limits. Do not forward proxy credentials to the origin. CONNECT response parser must not read ahead into TLS bytes. Total connection timeout covers proxy/PAC/TCP/CONNECT/inner TLS; blocking OS PAC work may finish in the background after cancellation.

GUI: a proxy settings dialog accessible from the main input area; mode, PAC/proxy URL, authentication and masked password; concise route summary. Include nonsecret proxy settings in history and reports. Add CLI options for system/PAC/manual routing and Windows authentication; no passwords on the command line. Update version, README and verification scope.

Implementation sequence:
1. Failing tests for settings normalization/credential rejection and route validation; implement settings and native PAC resolver.
2. Failing local proxy+TLS integration tests for CONNECT, proxy-side DNS, independent SNI, Basic reconnect, 407/403, malformed/oversized response, timeout/cancel and persistence secrecy. Implement transport. Exercise Windows auth with a local SSPI server where available.
3. Wire GUI and optional CLI; keep old history backward compatible. Build, inspect UI, run full tests, review changes and address findings.
4. Publish self-contained v1.1.0 EXE; smoke-test direct and local tunnel, archive source and verify rebuild. Push main/tag; create Release draft, upload artifacts, verify checksums, publish and verify remote state. Mark company PAC/domain-auth scenarios not directly tested.
