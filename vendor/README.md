# vendor/i-slint-core-1.18.1

Slint's `i-slint-core` 1.18.1, unchanged except for the family's bug fix and one small
VibeKey-only addition (both marked "VibeWare patch"), used through `[patch.crates-io]` in
Cargo.toml. Remove it (and the patch entry) once Slint ships the fix upstream and VibeKey no
longer needs the addition.

## The bug

A Text that is not drawn for two frames can lose its repaints for good. The software renderer
shapes text through a per-item text layout cache whose entries carry their own dependency
tracker; the item's partial-rendering tracker depends on the text only *through* that entry.
When the cache sweeps (after more than 1024 misses, which a window with changing rows reaches
within seconds), it drops the entries not used in the last two frames, trackers included, and
nothing tells the item. From then on its text changes mark nothing dirty: the status line stays
on "round 4" while the property says "round 75" (seen live in VibeTrace, 2026-10-19).

## The fix (two hunks, marked "VibeWare patch")

- `properties.rs`: `PropertyTracker::mark_dependents_dirty()`, crate-private.
- `item_rendering.rs`: `ItemCache::retain` and `ItemCache::release` mark the dependents of every
  tracker they drop dirty, so the item is drawn once more and registers on a fresh entry.

A headless test (the real software renderer with a reused buffer) reproduces it and fails
without the patch. Upstream (slint-ui/slint master, read 2026-10-20) still has the bug; the issue
is not filed yet.

## The addition: `SharedString::wipe_if_unique` (VibeKey only, R-KEY-1)

A VibeKey-only addition, not part of the family's patch: the other VibeWare apps' vendored
i-slint-core carries the repaint fix above and not this. Remove it when Slint offers a way to zero
a `SharedString` (or a secret-text property), and VibeKey's `drop_shown_text` with it.

What: `SharedString::wipe_if_unique()` writes zeros over the text in place when the string is the
only reference to its buffer, and returns false without writing while another clone shares it (or
for the empty string, whose shared null buffer has refcount -1). It needs
`SharedVector::is_unique`, crate-private.

Why: Slint has no way to change a `SharedString`'s bytes in place, and a dropped one is freed with
its bytes intact. VibeKey shows a BitLocker recovery key as a `SharedString` in a Text; when the
key stops being shown (Hide, the 60 s timer, Forget, the 10-minute wipe, sleep, a new read, the
window closing) the freed block would keep the 48 digits until reused, and sleep writes it to the
hiberfile. `controller.rs` `drop_shown_text` zeroes the text this way once the window's rows no
longer hold it. A test scans the test process's memory for the digits after each path
and fails without it.

The exact hunks (both marked "VibeWare patch"):

```diff
--- a/sharedvector.rs
+++ b/sharedvector.rs
@@ -162,6 +162,13 @@ impl<T> SharedVector<T> {
         // Safety: header is always fully allocated (even for SHARED_NULL).
         unsafe { (*self.inner.as_ptr()).header.capacity }
     }
+
+    /// VibeWare patch: true when this is the only handle to a real allocation (refcount 1), so
+    /// writing to it in place changes nothing anyone else sees (SHARED_NULL's is -1).
+    pub(crate) fn is_unique(&self) -> bool {
+        // Safety: header is always fully allocated (even for SHARED_NULL). Acquire: as `detach`.
+        unsafe { (*self.inner.as_ptr()).header.refcount.load(atomic::Ordering::Acquire) == 1 }
+    }
 }
 
 impl<T: Clone + PartialEq> SharedVector<T> {
--- a/string.rs
+++ b/string.rs
@@ -111,6 +111,23 @@ impl SharedString {
             self.inner.make_mut_slice()[prev_len] = first;
         }
     }
+
+    /// VibeWare patch: write zeros over the text when this is the only reference to its buffer,
+    /// so the block is freed holding zeros, not the text (a secret that was shown in a Text).
+    /// The string then reads as that many NUL characters. False, and nothing written, while
+    /// another clone shares the buffer, and for the empty string.
+    pub fn wipe_if_unique(&mut self) -> bool {
+        if !self.inner.is_unique() {
+            return false;
+        }
+        // Unique and no growth: `make_mut_slice` hands out this very buffer, no copy.
+        for b in self.inner.make_mut_slice().iter_mut() {
+            // Safety: a valid &mut u8; volatile so the zeros are not dropped as dead stores.
+            unsafe { core::ptr::write_volatile(b, 0) };
+        }
+        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
+        true
+    }
 }
 
 impl Deref for SharedString {
```
