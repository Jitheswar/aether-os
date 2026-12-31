# Design Documents Sitemap

| Link | Date | Author | Components | Description |
| :--- | :--- | :--- | :--- | :--- |
| [AetherOS v0.1](./aether-os.md) | 2026-12-31 | Jitheswar | `aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli` | User-space AI-first OS layer on Linux x86_64 with kernel-held capabilities, `openat2` + `bwrap` confinement, Elephant vs. Goldfish isolation, 3-zone KV-cache-friendly VCM, decoupled SQLite WAL stores (`audit.db`, `state.db`, `semfs.db`), and offline-verifiable inference over UDS. |
