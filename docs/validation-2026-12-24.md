# Validation batch, 2026-12-24

Purpose: decide whether free public proxies are usable for a browser-grade workload,
and whether the strict bar itself was the problem.

Method
- Source: 2,023 candidates sampled from the local database, no-auth rows only, status not dead.
  Mix: 700 http, 700 socks5, 623 https.
- Loose test: HTTPS GET of the echo Worker `/ip` through the proxy, certificate verified,
  X-Elite-Key header, 6 s timeout. Pass means the TLS handshake completed and the Worker answered.
- Strict test: for loose passes only, a 262,144-byte download through the same proxy,
  certificate verified, 12 s timeout; throughput = bytes / total elapsed.
- Concurrency 80, wall time 104 s, about 19.5 probes/second.

Results
| Measure | Count | Per 1,000 tested |
| --- | --- | --- |
| Tested | 2,023 | 1,000 |
| Loose pass | 60 | 29.7 |
| Full 256 KB transferred | 30 | 14.8 |
| Strict at 50 KB/s | 7 | 3.46 |
| Strict at 100 KB/s | 0 | 0.00 |

Failure mix: ProxyError 1192, ConnectTimeout 421, ConnectionError 271, ReadTimeout 83, none 30, SSLError 26.

Proxies clearing 50 KB/s: http;3.21.247.154:33549 (80.3 KB/s), http;35.43.246.3:55791 (79.8 KB/s), socks5;57.128.231.218:1005 (75.6 KB/s), http;3.231.160.150:7777 (69.3 KB/s), socks5;80.68.183.166:1080 (62.3 KB/s), http;3.26.199.107:53045 (52.4 KB/s), http;43.207.113.167:49062 (50.9 KB/s).

Reading
- At 100 KB/s the yield is zero across two thousand candidates. The bar is above what free
  public proxies deliver, so that number describes the bar as much as the proxies.
- At 50 KB/s the yield is 3.5 per thousand and the best candidate reaches
  80.3 KB/s. A pool large enough to matter therefore
  needs tens of thousands of candidates, or a paid/residential source.
- A pool built on loose passes alone would look populated and stall: on the 9Hits Viewer,
  three sessions fed from such a pool produced zero pages in three minutes.
