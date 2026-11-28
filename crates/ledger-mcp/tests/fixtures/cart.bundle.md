# cart.bundle.js

A small bundle for the Wakaru tests: three modules and an entry, minified, in the
shape webpack 5 writes for a production build. Wakaru reads it as `webpack5` and
splits it by its module table.

It was written by hand. The flake has no bundler or minifier, and nothing may be
downloaded, so the shape was typed out: a table of module functions keyed by number,
the `require` function `r` that runs each once, `r.d` for export getters, `r.o`, and
`r.r` to mark an ES module. No code was copied from webpack or any other project.

These are the modules it is the minified form of:

```js
// 318: src/api.js
const BASE = "https://api.shop.example/v1";
export function getCart(user) {
  return fetch(BASE + "/cart/" + user, { credentials: "include" }).then((r) => r.json());
}
export function placeOrder(cart) {
  return fetch(BASE + "/orders", { method: "POST", body: JSON.stringify(cart) });
}

// 642: src/money.js
export const money = (cents) => (cents / 100).toFixed(2) + " €";

// 907: src/main.js, the entry
import { getCart } from "./api.js";
import { money } from "./money.js";
async function show(user) {
  const cart = await getCart(user);
  document.title = cart.items.length + " items, " + money(cart.total);
}
show("me");
```

The euro sign is 3 bytes in UTF-8, so module 907 starts at a byte offset that differs
from its offset in characters. The file ends with one line break.

## The next build

`cart.bundle.v2.js` is the same bundle after a release that edited module 318 only:
`BASE` is `https://api.shop.example/v2`, and `getCart` also sends `x-client: web`. The
modules after it start 27 bytes later; their text is the same.

`cart.session` and `cart.v2.session` are the two builds of the site as
`ledger-capture web` writes them, with each bundle as the script at
`https://shop.example/static/js/main.js`. From the first to the second:

- the cart request moved from `/v1/cart/me` to `/v2/cart/me`;
- the bundle changed in module 318;
- a script was added, `chat.js`;
- the logo is served as `image/webp`, where it was `image/png`;
- the page says `X-Powered-By: Next.js 14.2.5`, where it said `14.2.3`;
- the `POST /v1/events` beacon is gone.
