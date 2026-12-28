# Contributing

Thanks for your interest. Project rules (see `v9-architecture.md`, §18):

- One independent unit (class / function / enum) per file; file name is the
  snake_case of the declaration.
- All identifiers, UI strings, logs and commit messages in **English**.
- All code comments (including doc comments) in **Persian**, on their own
  lines; technical terms stay in Latin script.
- No `utils`/`helpers`/barrel files; no static mutable state.
- UI code never imports `data`; domain code never imports Flutter.
- New dependencies require written justification and owner approval, and are
  pinned in the committed allowlist.
- Forks must respect `TRADEMARK.md`.

Checklist before a PR: `flutter analyze` clean, all tests green, and every
CI script in `tool/` passing.
