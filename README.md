# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/recx82-ship-it/log-redactor-makefun-20261216/rank.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/recx82-ship-it/log-redactor-makefun-20261216/reward.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

A [make.fun](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
entry that scrubs API keys, email addresses and 16-digit card numbers from a
log file, leaving every other byte exactly as it was. Least CPU time wins.

## How it works

`main.ts` (Node.js 22, standard library only) reads the single test file
from the input directory (`MAKEFUN_INPUT_DIR`, default `/input`) and writes
the sanitized log to the output directory (`MAKEFUN_OUTPUT_DIR`, default
`/output`), replacing in this exact order:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

Example: `user=alice@example.com token=sk_live_AbCd1234EfGh card=4532-1111-2222-3333 ok=200`
becomes `user=[EMAIL] token=[KEY] card=[CARD] ok=200`.

### Speed

- **Bytes, not decoded text.** The input is valid UTF-8 and every character
  the patterns can match is ASCII, while every byte of a multi-byte UTF-8
  character is ≥ 0x80. The file is therefore handled as a latin1 string
  (one char per byte) and written back as latin1, so bytes round-trip
  exactly with no UTF-8 decode/encode cost.
- **Keys and cards** use the brief's regexes directly (non-capturing group,
  unrolled card pattern — same matches); V8's regex engine scans for them
  faster than a hand-written loop.
- **Emails** use a hand-written scanner anchored on `@`, because the brief's
  email regex backtracks at nearly every word character in a log (its
  local-part class matches almost all of them). The scanner reproduces the
  regex's leftmost, greedy replace semantics exactly — maximal local-part
  run ending at the `@`, then the rightmost domain dot leaving at least one
  domain character before it and two letters after it — and was
  fuzz-checked against the regex on hundreds of thousands of inputs. On the
  1.8 MB practice log it cuts the email pass from ~70 ms to ~2 ms.

## License

MIT — see [LICENSE](LICENSE).
