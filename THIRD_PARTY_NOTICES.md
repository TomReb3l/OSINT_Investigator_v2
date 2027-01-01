# Third-party notices

## Sherlock Project (MIT licence)

The list of sites in `app/platforms.json` (names, profile addresses and the
text each site shows for a missing account) is derived from the
[Sherlock Project](https://github.com/sherlock-project/sherlock).
`tools/verify_platforms.py` checks every entry before it is used.

```
MIT License

Copyright (c) 2019 Sherlock Project

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Maigret (MIT licence)

Further sites in `app/platforms.json` are derived from
[Maigret](https://github.com/soxoj/maigret), verified the same way.

```
MIT License

Copyright (c) 2020-2026 Soxoj

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## disposable-email-domains (CC0 1.0)

`app/disposable_domains.txt` is a copy of the blocklist of the
[disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)
project, dedicated to the public domain.

## Python dependencies

Installed with `pip` and bundled into the release executables. Each package
remains under its own licence; exact versions are pinned or bounded in
`requirements.txt` and `requirements-capture.txt`.

| Package | Licence |
|---|---|
| FastAPI | MIT |
| Uvicorn | BSD-3-Clause |
| HTTPX | BSD-3-Clause |
| dnspython | ISC |
| phonenumbers | Apache-2.0 |
| Pillow | MIT-CMU |
| ReportLab | BSD |
| python-multipart | Apache-2.0 |
| cryptography | Apache-2.0 OR BSD-3-Clause |
| Segno | BSD |
| pypdf | BSD-3-Clause |
| Playwright (screenshot capture) | Apache-2.0 |

## DejaVu fonts

`assets/fonts/` holds DejaVu Sans, used for PDF reports. Its copyright and
permission notice is in [assets/fonts/LICENSE.txt](assets/fonts/LICENSE.txt).

## Lists downloaded at run time

These are fetched by each installation into its data directory and are not part
of this repository: the OFAC, EU, UN and UK sanctions lists, Spamhaus DROP, the
AWS and Cloudflare address ranges, and
[Ransomwhere](https://ransomwhe.re/) (CC BY 4.0).
