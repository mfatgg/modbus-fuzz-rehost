| Build | Engine | execs/s (median) | Bug | Found in | Time to find (median, s) |
|---|---|---|---|---|---|
| current | emu | 6420 | (nothing) | – | – |
| current | host-asan | 180556 | (nothing) | – | – |
| known | emu | 5743 | CVE-2026-54410 | 3/3 | 0.2 |
| known | emu | 5743 | CVE-2026-71254 | 3/3 | 47.8 |
| known | emu | 5743 | other fc=0x15: cursor past msg.buf | 3/3 | 7.3 |
| known | emu-crashonly | 8284 | CVE-2026-71254 | 2/3 | 110.4 |
| known | host-asan | 161975 | CVE-2026-54410 | 2/3 | 23.2 |
| known | host-asan | 161975 | CVE-2026-71254 | 3/3 | 198.1 |
| known | host-asan | 161975 | other fc=0x15: cursor past msg.buf | 1/3 | 27.7 |
| planted | emu | 5976 | planted-1-register-off-by-one | 3/3 | 19.5 |
| planted | emu | 5976 | planted-2-magic-command | 3/3 | 365.9 |
| planted | emu | 5976 | planted-3-unlock-table | 1/3 | 97.8 |
| planted | emu-crashonly | 6790 | planted-2-magic-command | 2/3 | 293.5 |
| planted | emu-crashonly | 6790 | planted-3-unlock-table | 1/3 | 147.9 |
| planted | host-asan | 124859 | planted-1-register-off-by-one | 3/3 | 1.2 |
| planted | host-asan | 124859 | planted-2-magic-command | 3/3 | 5.7 |
| planted | host-asan | 124859 | planted-3-unlock-table | 3/3 | 152.2 |
