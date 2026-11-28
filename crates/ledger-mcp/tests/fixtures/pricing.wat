;; A module a shop page loads to price its cart, written by hand for the tests. It asks
;; the page for the time, a way to log and its memory, and gives back a cart's total,
;; a discount and the tax rate. `pricing.wasm` is this text, built with the flake's
;; wasm-tools: `wasm-tools parse pricing.wat -o pricing.wasm`.
(module $pricing
  (import "env" "now" (func $now (result f64)))
  (import "env" "log" (func $log (param i32 i32)))
  (import "env" "memory" (memory 1))
  (global $tax (export "tax_rate") f32 (f32.const 0.2))
  (func $total (export "total") (param $count i32) (param $cents i32) (result i32)
    (call $log (i32.const 0) (i32.const 5))
    (i32.mul (local.get $count) (local.get $cents)))
  (func $discount (export "discount") (param $total f64) (result f64)
    (if (result f64) (f64.gt (call $now) (f64.const 0))
      (then (f64.mul (local.get $total) (f64.const 0.9)))
      (else (local.get $total))))
  (data (i32.const 0) "total")
  (@custom "build_id" "pricing-1")
)
