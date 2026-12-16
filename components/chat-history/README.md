# Chat-history collector

Aggregates transcript volume, retention, and secret-hit indicators across tools. Raw text stays under local `raw/`. Each secret-shaped value is also listed in `raw/chat-history-hits/secret-hits.csv` with its file, line, column, and the session file and message it came from.

| | |
|---|---|
| Evidence | `evidence/chat-history.json` |
| In `aiscan all` | yes |
| Deps | stdlib only |

Antigravity CLI uses one transcript per conversation, preferring
`transcript.jsonl`, then `transcript_full.jsonl`, then the corresponding
chunk files. Hit values and surrounding messages stay out of the briefing.

## Test

```powershell
.\scripts\test-component.ps1 -Name chat-history
.\aiscan.ps1 chat-history
```