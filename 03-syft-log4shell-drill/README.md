# 03 · Syft: the Log4Shell drill

> 9 December 2021, Log4Shell goes public. The question every company asked was "where do we
> run Log4j?" This project answers it twice: the way many teams did (searching systems for
> files), and from SBOMs. Only one of the two is right.

**Tool:** Syft 1.54.1 (plus Grype for one step) · **Time:** 20 minutes · **Run:** `./03-syft-log4shell-drill/run.sh`

## Did you know?

- Log4Shell (CVE-2021-44228) scored the maximum **CVSS 10.0** and could be triggered by a
  single logged string. CISA ordered US federal agencies to mitigate it by 24 December 2021.
- A year later, organisations were still struggling to find where Log4j was used, because
  they had no accurate inventory or SBOMs of their own software.
- Syft was released by Anchore in late 2020 with seven ecosystems; it now writes SBOMs in
  Syft JSON, SPDX and CycloneDX and converts between them.

## The idea

A small "fleet" of images (`fleet.txt`):

| Image | What is inside | Truth |
|---|---|---|
| kbx/orders:2.3 | `orders-service.jar`, a fat jar with **log4j-core 2.14.1** inside `BOOT-INF/lib/` | **affected** |
| kbx/reports:1.0 | log4j-core 2.17.1 | patched |
| kbx/payments:4.1 | log4j 1.2.17 (the old 1.x line, a different library) | not this CVE |
| kbx/search:7.0 | log4j-api 2.14.1 (the API jar, not the vulnerable core) | not this CVE |
| 4 base images | nginx and python | no Log4j |

1. **The file search** (`find / -name '*log4j*'` in each image) flags reports, payments and
   search, and **misses orders**, the only one that is really affected.
2. **The SBOM way**: Syft writes one SBOM per image (once, at build time). `whohas.py` then
   matches the exact package name and version range across all SBOMs in milliseconds and
   points at the nested path `orders-service.jar:log4j-core-2.14.1.jar`.
3. Grype rescans the orders SBOM, without the image, and flags CVE-2021-44228 as known
   exploited.
4. `sbom_diff.py` shows what changed between python:3.8-slim and python:3.13-slim.
5. `syft convert` turns the same SBOM into SPDX and CycloneDX for whoever asks.

## How this makes you safer

- **Speed:** the next "are we affected?" is a query, not a week of grepping servers.
- **Accuracy:** SBOMs see libraries nested inside archives and tell `log4j-core` from
  `log4j-api` and from Log4j 1.x.
- **Rescans for free:** yesterday's SBOM plus today's vulnerability data finds tomorrow's CVE.

## Run it

```bash
./03-syft-log4shell-drill/run.sh
python3 03-syft-log4shell-drill/whohas.py 03-syft-log4shell-drill/out/sboms openssl
```

## Try this next

1. Add your own image to `fleet.txt` and rerun.
2. Ask a different question: `whohas.py out/sboms jackson-databind --affected '<2.13.0'`.
3. Attach SBOMs to images in a registry with `cosign attest` (see project 04).

## Sources

- [ReversingLabs: Log4j is why you need an SBOM](https://www.reversinglabs.com/blog/log4j-is-why-you-need-an-sbom) (disclosure date, versions)
- [Contrast Security: one year after Log4Shell](https://www.contrastsecurity.com/security-influencers/one-year-after-log4shell-firms-still-struggle-to-hunt-down-log4j)
- [NIH/PMC review of Log4Shell](https://pmc.ncbi.nlm.nih.gov/articles/PMC10472545/) (CVSS 10.0, CISA deadline)
- [Anchore: Syft reaches v1.0](https://anchore.com/blog/syft-reaches-v1-0/)
