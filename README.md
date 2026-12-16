# Keychat Web

Keychat in the browser: an end-to-end encrypted chat client that runs entirely on the page.
Nothing is installed and there is no application server. The page talks directly to Nostr relays,
Cashu mints and Blossom media servers.

**Status: test deployment.** Identity, chat history and wallet are stored in the browser and are
tied to the address of the site. The address may still change, and local data does not move with
it, so keep your recovery phrase.

Live test site: https://kcres001.github.io/Keychat_Web/

## What it does

- Keychat 1.5 protocol: Signal double ratchet with PQXDH (Kyber1024) and rotating receiving
  addresses; interoperates with the Keychat apps.
- Friend requests, one-to-one chats, Signal small groups, MLS large groups (OpenMLS, RFC 9420).
- Encrypted images and files (AES-256-CTR, uploaded to Blossom).
- Cashu wallet: receive, send, Lightning top-up and payment, NUT-13 restore, relay stamps.
- Local storage is an encrypted SQLCipher database in OPFS, unlocked with a passphrase or a passkey.
- English by default, other languages can be switched in the top bar.

## How it is built

| Part | Where | Notes |
|---|---|---|
| Core | `rust/w0-probe` | Rust compiled to WebAssembly (`wasm32-unknown-unknown`, `wasm-bindgen --target web`) |
| libsignal | `rust/vendor/libsignal` | Trimmed copy of the Keychat fork, see its `README.md` |
| Worker | `src/probe.worker.ts` | Dedicated Worker: loads the wasm, owns the database and the relay connections |
| Page | `src/main.ts`, `src/chat-ui.ts` | Plain TypeScript and DOM, no UI framework |
| Texts | `src/i18n.ts`, `src/i18n/` | See "Languages" below |

Runtime dependencies of the page: none besides the wasm module. Build-time dependencies:
`vite` and `typescript` (see `package.json`), and the Rust crates in `rust/w0-probe/Cargo.toml`.

## Building

Requirements:

- Rust 1.94 or newer with the `wasm32-unknown-unknown` target
- `wasm-bindgen-cli` 0.2.130 (must match the `wasm-bindgen` version in `Cargo.lock`)
- A clang that can target wasm32, for the bundled SQLCipher C code (wasi-sdk 34 is what is used here)
- Node.js 22 or newer
- Optional: `wasm-opt` (binaryen) for a smaller wasm

```
npm install
npm run build:wasm     # Rust -> src/pkg (PowerShell script, Windows)
npm run typecheck
npm run build          # -> dist/, plus dist/integrity-manifest.json (SHA-256 of every file)
npm run dev            # local development server on http://127.0.0.1:5173
```

`scripts/build-wasm.ps1` looks for clang and `wasm-opt` on `PATH`; set `WASM_CLANG_DIR` and
`WASM_OPT_DIR` to point it at other directories.

The site must be served over HTTPS (or from `localhost`): OPFS, Web Locks, WebCrypto and passkeys
need a secure context.

## Tests

The self-tests load the built wasm in Node and need no network:

```
node scripts/self-test.mjs
node scripts/kc-wire-selftest.mjs
node scripts/kc-group-selftest.mjs
node scripts/kc-mls-selftest.mjs
node scripts/wallet-selftest.mjs
```

## Languages

English is the source language: the code calls `t('English text {0}', value)`. Every other
language is one file in `src/i18n/` that maps the English text to its translation and is
downloaded only when that language is selected. The languages and their order follow the Keychat
state tables: English, Spanish, French, Japanese, Chinese (Simplified), Chinese (Traditional).

To add a language, copy one of the files in `src/i18n/`, translate the values, and add the language to `LANGS`
and `loaders` in `src/i18n.ts`.

## Deployment

`dist/` is a static site with relative asset paths, so it can be served from a domain root or
from a sub-path. The test site is the `gh-pages` branch of this repository, which holds the
contents of `dist/` only.

## Licence

AGPL-3.0-only, see `LICENSE`. The bundled libsignal code is copyright Signal Messenger, LLC and
is also AGPL-3.0-only.
