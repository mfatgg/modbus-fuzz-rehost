| Build | Engine | execs/s (median) | Bug | Found in | Time to find (median, s) |
|---|---|---|---|---|---|
| current | emu | 6826 | (nothing) | – | – |
| current | host-asan | 208115 | (nothing) | – | – |
| known | emu | 6307 | CVE-2026-54410 | 3/3 | 0.2 |
| known | emu | 6307 | CVE-2026-71254 | 2/3 | 266.9 |
| known | emu | 6307 | other fc=0x15: cursor past msg.buf | 3/3 | 7.1 |
| known | emu-crashonly | 6788 | CVE-2026-71254 | 3/3 | 272.8 |
| known | host-asan | 189035 | CVE-2026-54410 | 3/3 | 119.5 |
| known | host-asan | 189035 | CVE-2026-71254 | 3/3 | 194.0 |
| planted | emu | 6401 | planted-1-register-off-by-one | 3/3 | 16.0 |
| planted | emu-crashonly | 6979 | (nothing) | – | – |
| planted | host-asan | 193488 | planted-1-register-off-by-one | 3/3 | 1.9 |
| planted | host-asan | 193488 | planted-2-magic-command | 3/3 | 139.8 |
| planted | host-asan | 193488 | planted-3-unlock-table | 3/3 | 101.2 |
