# 06 · Gitleaks: deleted is not gone

> Copy a credentials file into an image, use it, delete it in the next step. The file is gone
> from the final filesystem, and still inside the image for anyone who pulls it. Pass a token
> as a build argument instead, and it is printed in the image history.

**Tool:** Gitleaks 8.30.1 · **Time:** 20 minutes · **Run:** `./06-gitleaks-deleted-not-gone/run.sh`

## Did you know?

- **Codecov, 2021:** the attacker extracted a Google Cloud Storage key from an **intermediate
  layer** of Codecov's public Docker image, then used it to tamper with the Bash Uploader
  (project 04). Codecov's fix: squashed and multi-stage images, and rotating every key.
- GitGuardian's 2025 report counted **23.8 million** new secrets leaked on public GitHub in
  2024, found over **100,000 valid secrets** in 15 million public Docker Hub images, and
  found that 70 percent of secrets leaked in 2022 were still valid.
- Gitleaks was started by Zach Rice in 2018. In 2026 he launched a successor, Betterleaks,
  after losing full control of the Gitleaks repository.

## The idea

| Build | How the token gets in | Found by |
|---|---|---|
| `Dockerfile.leaky` | `COPY deploy.env`, use it, `rm` it | `gitleaks dir` on the unpacked layers |
| `Dockerfile.buildarg` | `--build-arg GITHUB_TOKEN=...` | `docker history \| gitleaks stdin` |
| `Dockerfile.secretmount` | `RUN --mount=type=secret,...` (BuildKit) | nothing, in layers or history |

`extract_layers.py` unpacks each layer of a `docker save` archive into its own folder, so
the finding points at the exact layer and path, for example `layer-07/tmp/deploy.env`.

`gitleaks.toml` adds a rule for this company's own token format (`kbx_live_` + 32 hex
characters) on top of the built-in rules, with an allowlist for the documented placeholder.
`rule-tests.txt` is its unit test: two strings that must be caught and three that must not.

## How this makes you safer

- You learn where secrets really hide: image layers, image history, build arguments.
- The BuildKit secret mount gives the build what it needs without storing it anywhere.
- Custom rules cover your internal token formats, which no vendor ruleset knows.

## Run it

```bash
./06-gitleaks-deleted-not-gone/run.sh
```

All tokens are random and generated at run time; reports use `--redact`.

## Try this next

1. Scan an image you actually ship: `docker save <image> -o img.tar`, unpack with
   `extract_layers.py`, then `gitleaks dir`.
2. Add a `.gitleaksignore` entry for one finding and see how the fingerprint works.
3. Put `gitleaks git --staged` in a pre-commit hook so secrets never reach history.

## Sources

- Codecov: [April 2021 post-mortem](https://about.codecov.io/apr-2021-post-mortem/) and the [CNCF TAG Security write-up](https://tag-security.cncf.io/community/catalog/compromises/2021/codecov/)
- GitGuardian: [State of Secrets Sprawl 2025](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2025/)
- [The New Stack: Gitleaks creator launches Betterleaks](https://thenewstack.io/betterleaks-open-source-secret-scanner/)
- Docker docs: [build secrets](https://docs.docker.com/build/building/secrets/)
