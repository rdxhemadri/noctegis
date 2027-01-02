# Captured CLI transcripts

These are real, unedited outputs captured from the `noctegis` release binary built
from the `0.1.0-alpha.2` source tree (Linux x86_64, 2027-01-02). Each transcript
contains the exact commands run and their combined stdout/stderr; throwaway Noctegis
homes under `/tmp` were used and deleted afterwards, so the decoy values and master
key no longer exist.

- `terminal.txt` — the session shown in `../terminal-demo.png`. Run each `$` command
  in order with `NOCTEGIS_HOME` pointing at an empty directory.
- `audit-tamper.txt` — copies the demo home to `/tmp/ntg-tamper`, verifies the chain,
  changes one field of event 2 with `sed`, and runs `audit verify` again. Shown in
  `../audit-tamper.png`.

Regenerate the SVG and PNG assets from these transcripts with:

```bash
python3 scripts/render-assets.py
```

`rsvg-convert` (librsvg) is required for PNG output. The graphics use the
JetBrainsMono Nerd Font (monospace) and Noto Sans (diagrams).
