//! Bounded, generation-and-binding-scoped registry mapping opaque [`MediaHandle`] values
//! to validated [`SignedMediaUrl`] entries held exclusively inside Rust.

use std::collections::{HashMap, VecDeque};

use icloud_photos::SignedMediaUrl;
use icloud_session::SessionBinding;

use crate::contract::{MediaHandle, MediaVariant};

struct RegistryEntry {
    binding: SessionBinding,
    variant: MediaVariant,
    url: SignedMediaUrl,
}

/// Bounded FIFO registry that keeps signed CDN URLs strictly inside the facade.
///
/// Cleared atomically whenever the session logs out, is revoked, or switches accounts/generations.
pub(crate) struct MediaHandleRegistry {
    max_entries: usize,
    next_token_id: u64,
    entries: HashMap<u64, RegistryEntry>,
    order: VecDeque<u64>,
}

impl MediaHandleRegistry {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            next_token_id: 1,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Registers a validated [`SignedMediaUrl`] under `binding` and returns an opaque [`MediaHandle`].
    pub(crate) fn insert(
        &mut self,
        binding: &SessionBinding,
        variant: MediaVariant,
        url: SignedMediaUrl,
    ) -> MediaHandle {
        while self.entries.len() >= self.max_entries {
            if let Some(oldest_id) = self.order.pop_front() {
                self.entries.remove(&oldest_id);
            } else {
                break;
            }
        }

        let token_id = self.next_token_id;
        self.next_token_id = self.next_token_id.saturating_add(1);
        let handle = MediaHandle::new(binding.generation(), token_id, variant);
        self.entries.insert(
            token_id,
            RegistryEntry {
                binding: binding.clone(),
                variant,
                url,
            },
        );
        self.order.push_back(token_id);
        handle
    }

    /// Resolves `handle` ONLY if it exists, matches `active_binding` (both DSID and generation),
    /// and matches `handle.variant()` and `handle.generation()`.
    pub(crate) fn resolve(
        &self,
        handle: MediaHandle,
        active_binding: &SessionBinding,
    ) -> Option<SignedMediaUrl> {
        if handle.generation() != active_binding.generation() {
            return None;
        }
        let entry = self.entries.get(&handle.token_id())?;
        if entry.binding != *active_binding || entry.variant != handle.variant() {
            return None;
        }
        Some(entry.url.clone())
    }

    /// Removes all cached media handles immediately.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}
