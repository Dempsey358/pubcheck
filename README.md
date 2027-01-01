# pubcheck

[日本語](README.ja.md)

**Check files before you publish them.** pubcheck scans folders, archives, Office documents, PDFs and images for things you probably did not mean to share:

- **Secrets** — passwords, API keys, tokens, private keys (AWS, Azure, GitHub, Slack, Stripe, OpenAI, Anthropic, Google, and more)
- **Personal information** — email addresses, user names in home folder paths (`C:\Users\<name>`, `/home/<name>`), plus Japanese phone numbers, postal codes, street addresses, names and My Number
- **Hidden metadata** — author / "last modified by" names, company names, comment authors, GPS location in photos, device serial numbers

Secret scanners such as [gitleaks](https://github.com/gitleaks/gitleaks) look at source code and git history. pubcheck covers the other half of "is this safe to post?": **the files themselves**, including what is buried inside a `.docx`, a `.zip` or a photo's EXIF data, with first-class support for Japanese text.

- Zero required dependencies (Python 3.10+)
- Matched values are **masked by default** so the report itself is safe to share
- Text, JSON and SARIF output (works with GitHub code scanning)
- Usable as a CLI, in CI, or as a pre-commit hook
- English and Japanese messages

## Install

```sh
pip install "pubcheck[all]"   # recommended: adds PDF text, HEIC and legacy .doc/.xls support
pip install pubcheck          # core only, no dependencies
```

Until the first release is on PyPI, install from source:

```sh
pip install "git+https://github.com/Dempsey358/pubcheck"
```

## Quick start

```sh
pubcheck .                        # scan the current folder
pubcheck release.zip slides.pptx  # scan specific files and archives
pubcheck . --lang ja              # Japanese messages
```

Example output:

```
docs/meeting.docx
  [MEDIUM] docProps/core.xml: Author name in document metadata (metadata, meta-author)  Ha*********
photos/IMG_0012.jpg
  [HIGH] EXIF GPS: GPS location in image metadata (metadata, meta-gps)  35.6***********
src/settings.py
  [HIGH] line 12: AWS access key ID (secret, aws-access-key-id)  AKIA****************

3 finding(s) in 3 file(s) (metadata 2, secret 1)
Values are hidden. Use --show-values to see them (careful in shared logs).
Scanned 41 file(s), 12 archive member(s), 8.3 MB
```

Exit codes: `0` nothing found (at or above `--fail-on`), `1` findings, `2` usage or config error.

## What it reads

| Type | Extensions / formats | What is checked |
|---|---|---|
| Text | any file that decodes as text (UTF-8, UTF-16, Shift_JIS/CP932) | all rules |
| Archives | `.zip`, `.tar`, `.tar.gz`, `.gz` (nested up to 5 levels) | every member |
| Office (OOXML) | `.docx` `.xlsx` `.pptx` and other zip-based formats | body text, comments, document properties, tracked-change authors |
| Office (legacy) | `.doc` `.xls` `.ppt` | text (better with `olefile`) |
| OpenDocument | `.odt` `.ods` `.odp` | body text and `meta.xml` |
| PDF | `.pdf` | document info and XMP metadata; page text with `pypdf` |
| Images | JPEG, PNG, WebP, TIFF; HEIC with `pillow-heif` | EXIF GPS, artist, camera, serial number, XMP, text chunks |

Files are detected by content, not only by extension. Encrypted archives and PDFs are reported as `encrypted` because their contents cannot be inspected.

## Rules

Run `pubcheck --list-rules` for the full list. Summary:

| Category | Rule ids |
|---|---|
| secret | `private-key`, `aws-access-key-id`, `aws-secret-access-key`, `github-token`, `gitlab-token`, `slack-token`, `slack-webhook`, `discord-webhook`, `stripe-key`, `google-api-key`, `google-oauth-secret`, `openai-key`, `anthropic-key`, `huggingface-token`, `telegram-bot-token`, `line-channel-token`, `sendgrid-key`, `azure-storage-key`, `npm-token`, `pypi-token`, `jwt`, `http-auth-header`, `url-credentials`, `password-assignment`, `password-jp` |
| pii | `email-address`, `jp-phone`, `jp-postal-code`, `jp-address`, `jp-address-city`, `jp-my-number`, `credit-card`, `jp-name-labeled`, `jp-name-honorific`, `user-home-path`, `custom-deny` |
| metadata | `meta-gps`, `meta-author`, `meta-last-modified-by`, `meta-company`, `meta-comment-author`, `meta-comment`, `meta-software`, `meta-serial`, `encrypted` |

Common placeholders such as `example.com` addresses, `xxxx`, `your-api-key` or `dummy` values are skipped automatically.

## Options

```
--format text|json|sarif   output format (default: text)
-o, --output FILE          write the report to a file
--lang en|ja               message language (default: from LANG, else en)
--show-values              print matched values unmasked
--fail-on low|medium|high|never   lowest severity that makes the exit code 1 (default: low)
--min-severity low|medium|high    hide findings below this severity
--exclude GLOB             skip matching paths (repeatable)
--no-default-excludes      also scan .git, node_modules, .venv, ...
--disable RULE             turn a rule off (repeatable)
--allow REGEX              ignore matched values that match this regex (repeatable)
--deny-list FILE           one term per line that must always be reported
--baseline FILE            ignore findings recorded in this baseline
--write-baseline FILE      record current findings as accepted and exit 0
--config FILE              config file (default: ./.pubcheck.json if present)
```

### Always catch your own name: `--deny-list`

Generic patterns cannot know your real name, your home address or your company's internal host names. Put them in a file **that you do not publish** and pass it in:

```sh
# ~/.pubcheck-deny.txt  (one term per line, # for comments)
pubcheck . --deny-list ~/.pubcheck-deny.txt
```

Any occurrence is reported as `custom-deny`, in text and in metadata. Matching ignores case and full-width/half-width differences.

### Config file

`.pubcheck.json` in the current folder is loaded automatically:

```json
{
  "exclude": ["dist/*", "*.min.js"],
  "disable": ["meta-software"],
  "allow": ["@example\\.org$"],
  "deny": []
}
```

Do not put real names in a committed config; use `--deny-list` with a private file instead.

### Suppressing findings

- Add `pubcheck:ignore` anywhere on a line to skip that line.
- Accept existing findings with `pubcheck . --write-baseline .pubcheck-baseline.json` and then run with `--baseline .pubcheck-baseline.json`. The baseline stores hashes, not the values.

## CI and pre-commit

GitHub Actions with code scanning:

```yaml
- run: pip install "pubcheck[all]"
- run: pubcheck . --format sarif -o pubcheck.sarif --fail-on never
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pubcheck.sarif
```

pre-commit:

```yaml
repos:
  - repo: https://github.com/Dempsey358/pubcheck
    rev: v0.1.0
    hooks:
      - id: pubcheck
```

## Use as a library

```python
from pubcheck.scanner import Scanner

scanner = Scanner()
for f in scanner.scan(["release.zip"]):
    print(f.severity, f.path, f.location, f.rule_id, f.redacted())
```

## Limitations

- pubcheck finds likely problems; it does **not** remove them. Fix the source file (for photos, re-export without location; for Office, use "Inspect Document").
- Name detection in free text is heuristic (labels like `氏名:` or honorifics like `様`). Use `--deny-list` for names that must never slip through.
- Text inside images (screenshots) is not read; there is no OCR.
- Git history is not scanned. Use gitleaks for that.
- A clean result is not a guarantee. Review what you publish.

## Contributing

Bug reports, new rules and false-positive reports are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Please never paste real secrets or personal data into an issue.

## License

[MIT](LICENSE)
