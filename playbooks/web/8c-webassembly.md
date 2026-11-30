# 8c. Read a WebAssembly module

**What it is for.** Some pages run part of their code as WebAssembly: pricing, image
work, a game, a codec, or code that signs requests. A module is a sealed box with a
list of what it asks the page for (imports) and what it gives back (exports). This
playbook reads that list, files checked claims about it, and gives you the module's
code in a readable form.

**When it applies.** A session holds a WebAssembly module that no `module_interface`
claim covers yet. A refuted or withdrawn claim covers nothing. A module whose facts
show no import and no export has nothing to claim, and does not count.

**It is all offline.** The capture kept each module's bytes as the page compiled them;
a proxy capture keeps each response served as `application/wasm`, which the client
fetched but may not have run. wasm-tools and wasm-decompile read those bytes. Nothing runs the module, and nothing is
sent to the site.

## List the modules

```
ask about=evidence subject=<session id>
```

A `module` row has the module's id, its size and the address the page fetched it from.
A module the page built from bytes it held has a `wasm://wasm/...` address. The row
also says whether facts and text were read from it yet.

## Read its interface

```
add_evidence kind=module_facts tool=wasm-tools inputs=["<module id>"]
```

```
imports 3, exports 3, memories 1: 1; custom sections: build_id, name
import "env" "now"  func () -> (f64)
import "env" "log"  func (i32, i32) -> ()
import "env" "memory"  memory 1
export "tax_rate"  global f32
export "total"  func (i32, i32) -> (i32)
export "discount"  func (f64) -> (f64)
```

- An import has two names: the first, such as `env`, groups what the page supplies.
- A signature is `(parameters) -> (results)` for a function. For a memory it is its
  size in 64 KiB pages, at least and at most; for a global, its type, with `mut` when
  the module may change it.
- Custom sections say how it was built. `name` means the module keeps its own names
  for its functions. `producers` names the compiler. `.debug_info` and other `.debug_`
  sections are DWARF, which can map the code back to its source.
- A module is read once per version of wasm-tools. Asking again starts no run.
- Past 50 imports or exports, the rest are counted. The module's text lists them all.

## What the imports tell you

The imports are what the module asks of the page. They are how it reaches anything
outside itself: the network, the page, the clock, storage. A module that imports
nothing that reaches out can only compute.

The JavaScript that supplies them is glue code in one of the session's scripts. Find
it with playbook 3: recover the script, then search the laid-out files for an import's
name. Rust built with wasm-bindgen names its imports `__wbg_...`; Emscripten names
them under `env`, with WASI calls under `wasi_snapshot_preview1`. Playbook 4 then finds
the addresses that glue calls.

## File a claim

Give the facts and the session, so the check knows which module was at the address:

```
propose claim={"kind": "module_interface", "module": "https://shop.example/pricing.wasm",
  "direction": "export", "name": "total", "item": "func",
  "signature": "(i32, i32) -> (i32)"} evidence=["<facts id>", "<session id>"]
```

- `module` is the address as the session has it, without its query string.
- `direction` is `import` or `export`. An import also names `from`, its first name.
- `item` is `func`, `table`, `memory`, `global` or `tag`.
- `signature` is optional. Copy it from the reply above; spaces next to parentheses,
  commas and arrows do not matter.
- A wrong claim is refuted with what the module has under that name, or the names
  nearest to it.

A claim says what the module declares, as wasm-tools reads it. It does not say the page
calls an export, or what a function does.

## Read the code

```
add_evidence kind=source_tree tool=wasm-decompile inputs=["<module id>"]
```

The reply names a directory with one file, `<module id>.dcmp`: the whole module as
code much like C. Read and search it with your own tools. A load or store of memory
reads like an array access with its type, such as `p[2]:int`. `import function` and
`export function` lines mark the interface. A function's name is the module's own when
it keeps a `name` section, and made up otherwise. What a function does is your reading,
not a fact the ledger checked. Say so when you report it.

## When to stop

Stop when each export the page's glue calls has a held claim, and you know what each
import reaches. Tell the person if:

- an import reaches the network, or the module holds what looks like a key, so a
  request may be built or signed inside the module;
- the module was compiled from bytes the page held, and its `wasm://` address is the
  only one: that address can change from one visit to the next;
- the module is too large for the tools' limits: a run is refused and records nothing.

You cannot run the module, change it, or fetch one the page did not compile. Only the
person can capture a page again to get one.

## What to do next

- Recover the glue script and find what it sends (playbooks 3 and 4).
- `ask about=playbooks` lists what applies now.
