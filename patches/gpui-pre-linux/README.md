# Edda GPUI Linux backend

This package contains Edda's modified copy of [gpui-pre-linux 0.3.15](https://crates.io/crates/gpui-pre-linux/0.3.15), based on Zed revision `a36d4850f3c087bfef8a3552e2e15d72d97efdf4`. It includes changes to Wayland windows and background blur, clipboard, display and portal handling. Upstream code is distributed under the included Apache-2.0 license. This fork is maintained by Edda.

Edda selects this backend directly on Linux so source installations and packaged builds use the same implementation.
