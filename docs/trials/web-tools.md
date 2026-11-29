# Trying the pinned web tools on real input

28 November 2026. Before any playbook is built on a tool, each one was run
once on real input from this machine. Nothing was sent anywhere.

**Input:** the trace viewer that ships inside Playwright, a Vite build with
no source maps: one 640 KB minified file, two of about 300 KB, a 6 KB
entry. For the fingerprint tool, one made-up response with common headers
and HTML.

| Tool | Version | What it did | Verdict |
| --- | --- | --- | --- |
| Wakaru | 1.17.0 | Split the 640 KB file into 105 readable modules in 2.5 s, with a `provenance.json` that maps each module to its byte range in the input | First choice for unbundling |
| webcrack | 2.16.0 | Handled the 6 KB file; crashed on the 640 KB one in its JSX step | Second choice, for obfuscated code only |
| ast-grep | 0.51.3 | The pattern `fetch($$$A)` found 15 calls in the minified files, with the address expression of each | The way to search code |
| retire.js | 6.1.2 | Found no library in the bundled files, which hold React, CodeMirror and xterm | Not for bundled code; not yet tried on a library served as its own file |
| jsluice | 2023 snapshot | Found 9 addresses, one of the 15 `fetch` calls | Dropped: unmaintained since 2024 and weaker than ast-grep here |
| Wappalyzer rules (wappalyzergo 0.3.11, through `ledger-fingerprint`) | | From saved headers and HTML: Cloudflare and its bot management, Next.js, Nginx 1.25.3, WordPress 6.4.2, jQuery 3.6.0, and what those imply | Works offline |

29 November 2026, for the WebAssembly part of playbook 8: wabt and
wasm-tools on three modules found on this machine, copied first: a Rust
image library built with wasm-bindgen (1.9 MB, 41 imports, 191 exports),
SQLite built with Emscripten (1.2 MB) and a tree-sitter grammar (1.4 MB).
Times are medians of 5 runs outside the sandbox, with the largest resident
memory of the 5.

| Tool | Version | What it did | Verdict |
| --- | --- | --- | --- |
| wasm-tools `print --skeleton` | 1.263.0 | The text format with every body and data segment left out: 4 to 14 ms, 11 to 12 MiB, 1.4 to 308 KB printed. Every name is quoted, with `\u{..}` escapes; a function's signature is written beside it | Reads a module's interface |
| wabt `wasm-objdump -x` | 1.0.41 | 14 to 180 ms, 11 MiB, 0.6 to 6.1 MB printed, most of it data segments. Names are printed as they are: an import from `a.b` named `c.d` reads as `a.b.c.d`, and a name holding a line break starts a line of its own | Dropped: a name can forge a line |
| wabt `wasm-decompile` | 1.0.41 | Code much like C, with the names the module keeps: 39 to 430 ms, 23 to 91 MiB, 4.3 to 6.1 MB | Makes a module readable |
| wasm-tools `print`, wabt `wasm2wat` | | The whole text format: 5 to 29 MB, hard to read | Not used |

A module of 2,000,000 empty functions (8 MB) is refused by wasm-tools, whose
limit is a million; wasm-decompile took 5.8 s and 993 MiB on it and printed
76 MB. Of 600,000 functions of 30 parameters (2.4 MB), wasm-tools printed
96 MB, and wasm-decompile held 2.3 GiB.

Not tried yet: mitmproxy and prettier, which are pinned for later playbooks,
and any of the tools on an obfuscated bundle.
