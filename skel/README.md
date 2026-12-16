# SRE home skeleton

`Containerfile` copies `sre/` to `/etc/skel-sre/`. On startup, `entrypoint.sh`
copies it into the EFS-backed `/home/sre` with `cp -rn`, preserving existing files.

## Shared agent instructions

Edit `sre/AGENTS.md` as the single source of investigation guidance. It becomes
`/home/sre/AGENTS.md` at runtime. Discovery uses the tools' default locations:

| Tool | Runtime instruction path | Discovery |
|------|--------------------------|-----------|
| pi | `/home/sre/AGENTS.md` | Ancestor of workspaces under the SRE home |
| OpenCode | `/home/sre/.config/opencode/AGENTS.md` | Global symlink to `../../AGENTS.md` |
| Codex | `/home/sre/.codex/AGENTS.md` | Global symlink to `../AGENTS.md` |
| Claude Code | `/etc/claude-code/CLAUDE.md` | Image-managed copy of `sre/AGENTS.md` |

The global links and Claude Code's managed file keep guidance available
inside cloned repositories. Claude Code gets the current image's guidance
even if an investigation has an older `/home/sre/AGENTS.md`.
pi walks ancestors beyond the repository root; launch it
under `/home/sre` to inherit the guidance. Custom config/home directories or
disabled instruction loading can bypass these defaults. This layout does not
install additional agents.

Existing investigations retain their files: startup adds missing paths but
does not replace instructions. Claude Code can still load existing personal
instructions alongside the managed file. If an older investigation has the
legacy `.claude/CLAUDE.md` symlink to `../AGENTS.md`, remove that symlink to
avoid loading stale guidance alongside the current copy. Keep customized
instructions.
