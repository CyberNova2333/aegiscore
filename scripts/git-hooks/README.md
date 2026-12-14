# Git Hooks for AegisCore

`scripts/git-hooks/commit-msg` validates new commit messages locally:

- Requires Conventional Commits subjects (`<type>(<scope>): <description>`) and rejects bare `Initial commit`.
- Requires DCO signoff for `CyberNova <295488275+CyberNova2333@users.noreply.github.com>`.
- Rejects AI/bot `Co-authored-by:` trailers.
- Rejects mentions of mirror platform `CNB` / `cnb.cool`.

## Enable Locally

```bash
git config core.hooksPath scripts/git-hooks
# or copy scripts/git-hooks/commit-msg to .git/hooks/commit-msg
```
