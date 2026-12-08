//! RandomX, Monero's proof-of-work hash, through the reference C++ library
//! (`randomx-rs`, maintained by Tari).
//!
//! RandomX runs a random program per hash on a virtual machine sized to fit a
//! general-purpose CPU (integer, floating-point and branch units, caches), so
//! custom hardware gains little over an ordinary CPU. Every hash is keyed: the
//! key (seed) seeds a 256 MiB cache through Argon2d, and the cache expands into
//! a 2 GiB dataset that programs read from.
//!
//! - Light mode (verification): 256 MiB cache only; dataset items are computed
//!   on demand. Slow per hash (tens per second per core) but cheap to set up.
//! - Fast mode (mining): the full dataset in memory. About 10x faster per hash,
//!   but building the dataset takes tens of seconds and 2 GiB of RAM.
//!
//! Both modes produce identical hashes.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};

/// RandomX key: 32 bytes taken from the id of the seed block (see `pow::seed_height`).
pub type Seed = [u8; 32];

/// Memory a light-mode cache uses.
pub const CACHE_BYTES: u64 = 256 << 20;
/// Memory a fast-mode dataset uses (2 GiB base plus 32 MiB of extra items).
pub const DATASET_BYTES: u64 = 2_181_038_016;
/// Caches kept for recent keys. Two cover an epoch switch; the rest absorb
/// side branches and tests that use several chains at once.
const KEPT_CACHES: usize = 4;

/// Flags the library recommends for this CPU (JIT, hardware AES, and on
/// macOS arm64 W^X-safe JIT pages).
fn flags() -> RandomXFlag {
    static FLAGS: OnceLock<RandomXFlag> = OnceLock::new();
    *FLAGS.get_or_init(RandomXFlag::get_recommended_flags)
}

/// A cache shared between threads. RandomX caches are read-only once
/// initialized, and the library allows many VMs on many threads to use one.
struct SharedCache(RandomXCache);
// SAFETY: the cache memory is written only during `RandomXCache::new`, before
// it is shared; afterwards every VM only reads it.
unsafe impl Send for SharedCache {}
unsafe impl Sync for SharedCache {}

type CacheSlot = Arc<OnceLock<SharedCache>>;
type CacheList = Mutex<VecDeque<(Vec<u8>, CacheSlot)>>;

/// Most recently used caches, newest last. Each slot is initialized once, by
/// the first thread that needs it, without holding the list lock.
fn caches() -> &'static CacheList {
    static CACHES: OnceLock<CacheList> = OnceLock::new();
    CACHES.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// The light-mode cache for `key`, building it on first use (about 0.3 s).
fn cache_for(key: &[u8]) -> RandomXCache {
    let slot = {
        let mut list = caches().lock().unwrap_or_else(|e| e.into_inner());
        let slot = match list.iter().position(|(k, _)| k == key) {
            Some(i) => list.remove(i).expect("index from position").1,
            None => Arc::new(OnceLock::new()),
        };
        list.push_back((key.to_vec(), slot.clone()));
        if list.len() > KEPT_CACHES {
            list.pop_front();
        }
        slot
    };
    let shared = slot.get_or_init(|| {
        SharedCache(RandomXCache::new(flags(), key).expect("RandomX cache allocation (256 MiB) failed"))
    });
    shared.0.clone()
}

fn to_hash(bytes: Vec<u8>) -> [u8; 32] {
    bytes.try_into().expect("RandomX hashes are 32 bytes")
}

thread_local! {
    /// One light-mode VM per thread, re-pointed at a new cache when the key changes.
    static LIGHT_VM: RefCell<Option<(Vec<u8>, RandomXVM)>> = const { RefCell::new(None) };
}

/// RandomX hash of `input` under `key`, in light mode. Used to verify blocks.
/// Panics only if RandomX cannot allocate memory, so a resource failure is
/// never mistaken for an invalid block.
pub fn light_hash(key: &[u8], input: &[u8]) -> [u8; 32] {
    LIGHT_VM.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.as_mut() {
            Some((k, _)) if k.as_slice() == key => {}
            Some((k, vm)) => {
                vm.reinit_cache(cache_for(key)).expect("light VM accepts a cache");
                *k = key.to_vec();
            }
            None => {
                let vm = RandomXVM::new(flags(), Some(cache_for(key)), None).expect("RandomX light VM creation failed");
                *slot = Some((key.to_vec(), vm));
            }
        }
        let (_, vm) = slot.as_ref().expect("VM set above");
        to_hash(vm.calculate_hash(input).expect("RandomX hash of non-empty input"))
    })
}

/// A full 2 GiB dataset for one key, shared by all mining threads.
pub struct Dataset {
    key: Vec<u8>,
    inner: RandomXDataset,
}
// SAFETY: like the cache, the dataset is written only while it is built, before
// it is shared; VMs only read it.
unsafe impl Send for Dataset {}
unsafe impl Sync for Dataset {}

impl Dataset {
    /// Expand the cache for `key` into the full dataset. Takes tens of seconds
    /// on one thread and allocates `DATASET_BYTES`.
    pub fn build(key: &[u8]) -> Result<Dataset, String> {
        let inner = RandomXDataset::new(flags(), cache_for(key), 0).map_err(|e| format!("RandomX dataset: {e}"))?;
        Ok(Dataset { key: key.to_vec(), inner })
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

/// A fast-mode VM bound to one dataset. Not shareable: each mining thread makes its own.
pub struct FastVm {
    vm: RandomXVM,
    dataset: Arc<Dataset>,
}

impl FastVm {
    pub fn new(dataset: Arc<Dataset>) -> Result<FastVm, String> {
        let vm = RandomXVM::new(flags() | RandomXFlag::FLAG_FULL_MEM, None, Some(dataset.inner.clone()))
            .map_err(|e| format!("RandomX fast VM: {e}"))?;
        Ok(FastVm { vm, dataset })
    }

    pub fn key(&self) -> &[u8] {
        self.dataset.key()
    }

    pub fn hash(&self, input: &[u8]) -> [u8; 32] {
        to_hash(self.vm.calculate_hash(input).expect("RandomX hash of non-empty input"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference vectors from the RandomX repository (tests/tests.cpp).
    const VECTORS: [(&[u8], &[u8], &str); 3] = [
        (b"test key 000", b"This is a test", "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"),
        (b"test key 000", b"Lorem ipsum dolor sit amet", "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969"),
        (
            b"test key 001",
            b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua",
            "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc",
        ),
    ];

    #[test]
    fn light_mode_matches_reference_vectors() {
        for (key, input, expected) in VECTORS {
            assert_eq!(hex::encode(light_hash(key, input)), expected);
        }
        // Switching back to an earlier key on the same thread still works.
        assert_eq!(hex::encode(light_hash(VECTORS[0].0, VECTORS[0].1)), VECTORS[0].2);
    }

    #[test]
    fn cache_list_is_bounded() {
        for i in 0..(KEPT_CACHES as u8 + 2) {
            light_hash(&[b'k', i], b"x");
        }
        assert!(caches().lock().unwrap().len() <= KEPT_CACHES);
    }

    /// Builds the 2 GiB dataset (about 30 s). Run with `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn fast_mode_matches_light_mode() {
        let (key, input, expected) = VECTORS[0];
        let vm = FastVm::new(Arc::new(Dataset::build(key).unwrap())).unwrap();
        assert_eq!(vm.key(), key);
        assert_eq!(hex::encode(vm.hash(input)), expected);
    }
}
